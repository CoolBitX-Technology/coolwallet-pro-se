/**
 * 
 */
package coolbitx;

import coolbitx.sio.StoreInterface;
import javacard.framework.AID;
import javacard.framework.Applet;
import javacard.framework.AppletEvent;
import javacard.framework.ISOException;
import javacard.framework.ISO7816;
import javacard.framework.APDU;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.CryptoException;
import javacardx.apdu.ExtendedLength;

/**
 * 
 * @author Hank Liu <hankliu@coolbitx.com>
 */
public class Main extends Applet implements AppletEvent, ExtendedLength {

	private static final short ver = 351;

	private static boolean isInit = false;

	private byte[] longBuf;
	private byte[] destBuf;
	public static final short bufferLength = 3800;
	public static final short destBufLength = 3800;
	// CoolSeedBackup builds the backup after the response in destBuf
	private static final short COOLSEED_WORK_OFFSET = 256;

	private byte[] signAesKey;

	// One-time private key issued by 8058 (32B) followed by a "ready" byte.
	// It decrypts one 8010 or 802A and is then cleared.
	private byte[] oneTimeKey;
	// One-time public key of the app from 802C: 8098 encrypts its reply to it.
	private byte[] appOneTimeKey;
	private static final short ONE_TIME_KEY_READY = Common.LENGTH_PRIVATEKEY;
	private static final short LENGTH_CHALLENGE = 16;
	// AES-CBC ciphertext lengths (PKCS#5 padding) of the register data (99B),
	// of a seed (64B) and of a seed with the Cardano master key (160B).
	private static final short LENGTH_REGISTER_PLAIN = 99;
	private static final short LENGTH_REGISTER_CIPHER = 112;
	private static final short LENGTH_SEED_CIPHER = 80;
	private static final short LENGTH_SEED_CIPHER_MAX = 176;
	// Version of what is signed over the one-time public key, and of who
	// signs it. 1: KEY_SE_TRANS signs label || cardId || challenge || key.
	private static final byte ONE_TIME_KEY_TYPE = 1;
	private static final byte[] oneTimeKeyLabel = {'C', 'W', '-', 'E', 'P', 'H', '-', '1'};

	static byte[] nonce;
	// static byte[] workspace;
	private byte[] path;

	public static boolean factoryMode = false;
	public static boolean developMode = false;

	static final byte[] storeAid = {'B', 'a', 'c', 'k', 'u', 'p', 'A', 'p', 'p', 'l', 'e', 't',};
	static AID storeAppAid;
	static StoreInterface storeInterface;

	public static void install(byte[] bArray, short bOffset, byte bLength) {
		// GP-compliant JavaCard applet registration
		byte aidLength = bArray[bOffset++];
		short aidOffset = bOffset;
		bOffset += aidLength;

		byte controlLength = bArray[bOffset++];
		bOffset += controlLength;

		byte paraLength = bArray[bOffset++];
		short paraOffset = bOffset;
		new Main(bArray, paraOffset, paraLength).register(bArray, aidOffset, aidLength);
		storeAppAid = new AID(storeAid, (short) 0, (byte) storeAid.length);
		storeInterface =
				(StoreInterface) JCSystem.getAppletShareableInterfaceObject(storeAppAid, (byte) 0);
	}

	protected Main(byte[] bArray, short bOffset, short length) {
		if (length == 1) {
			byte argu = bArray[bOffset];
			if ((argu & 0x80) != 0) {
				factoryMode = true;
			}
			if ((argu & 0x40) != 0) {
				developMode = true;
			}
		}
		longBuf = new byte[bufferLength];
		destBuf = new byte[destBufLength];
		nonce = JCSystem.makeTransientByteArray(Common.LENGTH_NONCE, JCSystem.CLEAR_ON_DESELECT);
		signAesKey = JCSystem.makeTransientByteArray((short) 32, JCSystem.CLEAR_ON_DESELECT);
		oneTimeKey = JCSystem.makeTransientByteArray((short) (Common.LENGTH_PRIVATEKEY + 1),
				JCSystem.CLEAR_ON_DESELECT);
		appOneTimeKey = JCSystem.makeTransientByteArray(Common.LENGTH_PUBLICKEY,
				JCSystem.CLEAR_ON_DESELECT);
		path = new byte[102];
		WorkCenter.init();
		NonceUtil.init();
		SignUtil.init();
		Bip39.init();
		EcdhUtil.init();
		KeyUtil.init();
		Ripemd.init();
		CardInfo.init(true);
		FlowCounter.init();
		ScriptInterpreter.init();
		CardInfo.defaultSettings();
	}

	public void deselect() {
		SecureSession.reset();
	}

	public void process(APDU apdu) {
		// Good practice: Return 9000 on SELECT
		if (selectingApplet()) {
			if (!isInit) {
				Sha3.init();
				Sha2.init();
				Blake2b.init();
				Blake3.init();
				ShaUtil.init();
				KeyManager.init(); // must after ShaUtil
				DeviceManager.init(true);
				KeyStore.derive(KeyGenerate.CARD_PRO);
				isInit = true;
			}
			return;
		}
		byte[] apduBuf = apdu.getBuffer();
		boolean secureCommand = SecureSession.isSecureCommand(apduBuf);
		if (!secureCommand && apduBuf[ISO7816.OFFSET_CLA] != (byte) 0x80) {
			ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
		}
		if (!factoryMode) {
			boolean contactMedia = (APDU.getProtocol() & APDU.PROTOCOL_MEDIA_MASK) == 0;
			if (!contactMedia) {
				if (((apduBuf[ISO7816.OFFSET_INS] != (byte) 0xCA)
						&& (apduBuf[ISO7816.OFFSET_INS] != 0x52)
						&& (apduBuf[ISO7816.OFFSET_INS] != 0x53))) {
					ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
				}
			}
		}
		if (secureCommand) {
			processSecure(apdu);
			return;
		}

		short dataLength = apdu.setIncomingAndReceive();
		short dataOffset = apdu.getOffsetCdata();
		short overallLength = apdu.getIncomingLength();

		byte[] buf = null;

		if (dataOffset == ISO7816.OFFSET_CDATA) {
			buf = apduBuf;
		} else if (dataOffset == ISO7816.OFFSET_EXT_CDATA) {
			buf = longBuf;
			// The data must fit behind the 7-byte extended header. Checked
			// against the declared length and again for every block.
			short capacity = (short) (longBuf.length - ISO7816.OFFSET_EXT_CDATA);
			if (overallLength < 0 || overallLength > capacity || dataLength > capacity) {
				ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
			}
			Util.arrayFillNonAtomic(longBuf, Common.OFFSET_ZERO, (short) longBuf.length, (byte) 0);
			// Copy APDU & data length
			dataOffset = Util.arrayCopyNonAtomic(apduBuf, Common.OFFSET_ZERO, buf,
					Common.OFFSET_ZERO, (short) 7);
			// Copy data
			Util.arrayCopyNonAtomic(apduBuf, dataOffset, buf, dataOffset, dataLength);
			if (dataLength != overallLength) {
				short received = 0;
				do {
					received = apdu.receiveBytes((short) 0);
					if (received > (short) (capacity - dataLength)) {
						ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
					}
					Util.arrayCopyNonAtomic(apduBuf, (short) 0, buf,
							(short) (dataOffset + dataLength), received);
					dataLength += received;
				} while (received != 0);
			}
		} else {
			ISOException.throwIt(ErrorMessage.APDU_DATA_OFFSET_INVALID);
		}
		short processLength;
		short destOffset = 0;
		short resultLength = 0;
		FlowCounter.reset();
		WorkCenter.reset();
		CardInfo.reset();
		// m_sha_256 is shared and only used within one command. A command that
		// throws (or returns early) before doFinal leaves data in it, which
		// would corrupt the next command's hash. The script digests are not
		// reset here: segmented signing hashes across commands.
		ShaUtil.m_sha_256.reset();

		try {
			switch (buf[ISO7816.OFFSET_INS]) {
				case (byte) 0x08:// verifyDfuSig
					ShaUtil.SHA256(buf, dataOffset, Common.LENGTH_SHA256, destBuf, destOffset);
					short signOffset = (short) (dataOffset + Common.LENGTH_SHA256);
					short signLength = (short) (dataLength - Common.LENGTH_SHA256);
					SignUtil.verifyData(destBuf, destOffset, Common.LENGTH_SHA256, buf, signOffset,
							signLength,
							KeyUtil.getPubKey(UniqueImplement.DFUPubKey, Common.OFFSET_ZERO));
					FlowCounter.checkValue((short) 2);
					break;
				case (byte) 0x10: {// register
					// Only the encrypted form (P1=1) is accepted.
					if (buf[(short) (ISO7816.OFFSET_P1)] != 1) {
						ISOException.throwIt(ErrorMessage.REGISTER_PLAINTEXT_REJECTED);
					}
					// Checked before decrypting: the plaintext goes to a
					// workspace buffer of this size.
					if (dataLength != (short) (Common.LENGTH_PUBLICKEY + Common.LENGTH_MAC
							+ LENGTH_REGISTER_CIPHER)) {
						ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
					}
					// Decrypt into the RAM workspace and zero it on every exit.
					byte[] registerData = WorkCenter.getWorkspaceArray(WorkCenter.WORK);
					short registerDataOffset =
							WorkCenter.getWorkspaceOffset(LENGTH_REGISTER_CIPHER);
					try {
						dataLength = decryptWithOneTimeKey(buf, dataOffset, dataLength,
								registerData, registerDataOffset);
						if (dataLength != LENGTH_REGISTER_PLAIN) {
							ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
						}
						if (DeviceManager.isFreezed()) {
							ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
						}
						if (DeviceManager.isFull()) {
							ISOException.throwIt(ISO7816.SW_FILE_FULL);
						}
						DeviceManager.setDevice(registerData, registerDataOffset, destBuf,
								destOffset);
					} finally {
						Util.arrayFillNonAtomic(registerData, registerDataOffset,
								LENGTH_REGISTER_CIPHER, (byte) 0);
					}
					WorkCenter.release(WorkCenter.WORK, LENGTH_REGISTER_CIPHER);
					resultLength = Common.LENGTH_APP_ID;
					break;
				}
				case (byte) 0x14:// changePairingStatus
					Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
					dataLength -= 92;
					if (buf[(short) (ISO7816.OFFSET_P1)] == 0) {
						DeviceManager.setFreezed(false);
					} else if (buf[(short) (ISO7816.OFFSET_P1)] == 1) {
						DeviceManager.setFreezed(true);
					} else {
						ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
					}
					break;
				case (byte) 0x18:// getSePairedDevices
					Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
					dataLength -= 92;
					resultLength = DeviceManager.getDeviceList(destBuf, destOffset);
					break;
				case (byte) 0x1A:// getPairPwd
				{
					// data = app one-time public key(65B) || appId || signature
					Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
					dataLength -= 92;
					checkAppOneTimeKey(buf, dataOffset, dataLength);
					processLength = DeviceManager.getPassword(destBuf, destOffset);
					// The reply is encrypted to the key in the signed request,
					// not to the app's pairing key.
					resultLength = EcdhUtil.encrypt(destBuf, destOffset, processLength, buf,
							dataOffset, destBuf, destOffset);
					break;
				}
				case (byte) 0x1C: {
					// removeOtherSeDevices
					Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
					dataLength -= 92;
					byte removeDevice = DeviceManager.isRegistered(buf, dataOffset);
					if (removeDevice == 0) {
						ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
					}
					DeviceManager.removeDevice(removeDevice);
					break;
				}
				case (byte) 0x1E:// renameOwnSeDevice
					Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
					dataLength -= 92;
					DeviceManager.setName(buf, dataOffset);
					break;
				case (byte) 0x24:// createWallet
					CardInfo.checkWalletStatusNotEqual(Common.WALLET_CREATED);
					Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
					dataLength -= 92;
					if (buf[(short) (dataOffset)] != 12 && buf[(short) (dataOffset)] != 18
							&& buf[(short) (dataOffset)] != 24) {
						ISOException.throwIt(ISO7816.SW_WRONG_DATA);
					}
					Bip39.createWallet(buf[(short) (dataOffset)]);
					CardInfo.setWalletStatus(Common.WALLET_DISPLAY);
					break;
				case (byte) 0x26:// readNumberMnemonic
					CardInfo.checkWalletStatusEqual(Common.WALLET_DISPLAY);
					resultLength = Bip39.getNumberMnemonic(destBuf, destOffset);
					break;
				case (byte) 0x2E: {
					// finishBackup
					CardInfo.checkWalletStatusEqual(Common.WALLET_DISPLAY);
					byte compareIfZero = Util.arrayCompare(buf, dataOffset, Bip39.zeroSum,
							Common.OFFSET_ZERO, (short) 4);
					byte compareResult = Util.arrayCompare(buf, dataOffset, Bip39.sum,
							Common.OFFSET_ZERO, (short) 4);
					if (compareIfZero == 0 || compareResult != 0) {
						ISOException.throwIt(ISO7816.SW_DATA_INVALID);
					}
					CardInfo.setWalletStatus(Common.WALLET_CALCULATION);
					break;
				}
				case (byte) 0x92:// readMnemonicIndex
					CardInfo.checkWalletStatusEqual(Common.WALLET_CALCULATION);
					resultLength = Bip39.getMnemonicIndex(destBuf, destOffset);
					break;
				case (byte) 0x22:// setSeed for mcu
					KeyManager.setSeed(buf, dataOffset, dataLength);
					CardInfo.setWalletStatus(Common.WALLET_CREATED);
					break;
				case (byte) 0x2A: {// setSeed
					CardInfo.checkWalletStatusNotEqual(Common.WALLET_CREATED);
					Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
					dataLength -= 92;
					// Checked before decrypting: the plaintext goes to a
					// workspace buffer of the larger size.
					short seedCipherLength =
							(short) (dataLength - Common.LENGTH_PUBLICKEY - Common.LENGTH_MAC);
					if (seedCipherLength != LENGTH_SEED_CIPHER
							&& seedCipherLength != LENGTH_SEED_CIPHER_MAX) {
						ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
					}
					// Decrypt into the RAM workspace and zero it on every exit.
					byte[] seedData = WorkCenter.getWorkspaceArray(WorkCenter.WORK);
					short seedDataOffset = WorkCenter.getWorkspaceOffset(LENGTH_SEED_CIPHER_MAX);
					try {
						dataLength = decryptWithOneTimeKey(buf, dataOffset, dataLength, seedData,
								seedDataOffset);
						KeyManager.setSeed(seedData, seedDataOffset, dataLength);
					} finally {
						Util.arrayFillNonAtomic(seedData, seedDataOffset, LENGTH_SEED_CIPHER_MAX,
								(byte) 0);
					}
					WorkCenter.release(WorkCenter.WORK, LENGTH_SEED_CIPHER_MAX);
					CardInfo.setWalletStatus(Common.WALLET_CREATED);
					break;
				}
				case (byte) 0x2C:// authGetAccountExtendedKey
					CardInfo.checkWalletStatusEqual(Common.WALLET_CREATED);
					// data = app one-time public key(65B) || appId || signature
					Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
					dataLength -= 92;
					checkAppOneTimeKey(buf, dataOffset, dataLength);
					// 8098 encrypts to this key for as long as the authorization
					// lasts (until the applet is deselected or the next 802C).
					Util.arrayCopyNonAtomic(buf, dataOffset, appOneTimeKey, Common.OFFSET_ZERO,
							Common.LENGTH_PUBLICKEY);
					CardInfo.set(CardInfo.AUTH_GET_KEY, true);
					break;
				case (byte) 0x98:// readAccountExtendedKey
				{
					if (CardInfo.is(CardInfo.AUTH_GET_KEY) == false) {
						ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
					}
					processLength = KeyManager.getDerivedPublicKeyByPath(buf, dataOffset,
							dataLength, true, buf, dataOffset);
					// encrypt account extended public key to the key from 802C
					resultLength = EcdhUtil.encrypt(buf, dataOffset, processLength,
							appOneTimeKey, Common.OFFSET_ZERO, destBuf, destOffset);
					break;
				}
				case (byte) 0x30:// clearTx
					CardInfo.set(CardInfo.AUTH_TX, false);
					CardInfo.set(CardInfo.TRANSCATION_STATE, Common.STATE_NONE);
					break;
				case (byte) 0x34:// finishPrepare
					UniqueImplement.checkState(Common.STATE_PREPARE);
					CardInfo.set(CardInfo.TRANSCATION_STATE, Common.STATE_WAITING_AUTH);
					break;
				case (byte) 0x46:// getNewTxDetail
					UniqueImplement.checkState(Common.STATE_WAITING_AUTH);
					resultLength = ScriptInterpreter.getTxDetail(destBuf, destOffset);
					break;
				case (byte) 0x38:// authorizeTx
					UniqueImplement.checkState(Common.STATE_WAITING_AUTH);
					CardInfo.set(CardInfo.AUTH_TX, true);
					CardInfo.set(CardInfo.TRANSCATION_STATE, Common.STATE_TX);
					break;
				case (byte) 0x3A:// getTxKey
					UniqueImplement.checkState(Common.STATE_TX);
					if (!CardInfo.is(CardInfo.AUTH_TX)) {
						ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
					}
					Util.arrayCopyNonAtomic(signAesKey, Common.OFFSET_ZERO, destBuf, destOffset,
							(short) 32);
					resultLength = 32;
					break;
				case (byte) 0x50:// hi
					if (dataLength != Common.LENGTH_APP_ID) {
						ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
					}
					if (DeviceManager.isRegistered(buf, dataOffset) == 0) {
						ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
					}
					CardInfo.set(CardInfo.TRANSCATION_STATE, Common.STATE_PREPARE);
					break;
				case (byte) 0x52:// getVersion
				{
					Util.setShort(destBuf, destOffset, ver);
					if (buf[ISO7816.OFFSET_P1] == 0x12 && buf[ISO7816.OFFSET_P2] == 0x34) {
						byte isFactory = (byte) (Main.factoryMode ? 1 : 0);
						byte isDevelop = (byte) (Main.developMode ? 1 : 0);
						destBuf[0] = isFactory;
						destBuf[1] = isDevelop;
					}
					resultLength = 2;
					break;
				}
				case (byte) 0x53:// getSigningScriptVersion
					Util.setShort(destBuf, destOffset, ScriptInterpreter.scriptVersion);
					resultLength = 2;
					break;
				case (byte) 0x54:// getNonce
					NonceUtil.randomNonce(nonce, Common.OFFSET_ZERO, Common.LENGTH_NONCE);
					CardInfo.set(CardInfo.NONCE_ACTI, true);
					Util.arrayCopyNonAtomic(nonce, Common.OFFSET_ZERO, destBuf, destOffset,
							Common.LENGTH_NONCE);
					resultLength = Common.LENGTH_NONCE;
					break;
				case (byte) 0x58:// getEphemeralKey
					resultLength = issueOneTimeKey(buf, dataOffset, dataLength, destOffset);
					break;
				case (byte) 0x56:// reset
					KeyManager.clearKey();
					DeviceManager.reset();
					ScriptInterpreter.reset();
					CoolSeedBackup.reset();
					CardInfo.defaultSettings();
					break;
				case (byte) 0x60:// updateBalanceData
					Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
					dataLength -= 92;
					CardInfo.setBalance(buf, dataOffset, dataLength);
					break;
				case (byte) 0x62:// getBalanceData
					resultLength = CardInfo.getBalance(destBuf, destOffset);
					break;
				case (byte) 0x64:// changeDisplayType
					Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
					CardInfo.setDisplayType(buf[(short) (ISO7816.OFFSET_P1)], false);
					break;
				case (byte) 0x66:// getCardInfo
				{
					// [Pair_Status(1B)][Freeze_Status(1B)][PairedRemainTimes(1B)]
					short ptr = DeviceManager.getCardInfo(destBuf, destOffset);
					// [Wallet_Status(1B)][Account_Digest(5B)][DisplayType(1B)][BIP32_ED25519_Is_Init(1B)][Account_Digest_20_Bytes(20B)]
					ptr = CardInfo.getCardInfo(destBuf, ptr);

					// prt = 31
					resultLength = ptr;
					break;
				}
				case (byte) 0x68:// echo
					destOffset = 0;
					Util.arrayCopyNonAtomic(buf, (short) 0, destBuf, destOffset,
							(short) (dataOffset + dataLength));
					resultLength = (short) (dataOffset + dataLength);
					break;
				case (byte) 0x6A:// updateIndexIdData
					Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
					dataLength -= 92;
					processLength = indexIdLength(buf[ISO7816.OFFSET_P1]);
					if (dataLength < processLength) {
						ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
					}
					CardInfo.setIndexId(buf, dataOffset, processLength);
					break;
				case (byte) 0x6C:// getIndexIdData
					resultLength = indexIdLength(buf[ISO7816.OFFSET_P1]);
					CardInfo.getIndexId(destBuf, destOffset, resultLength);
					break;
				case (byte) 0x70:// delay
					for (byte i = 0; i < buf[ISO7816.OFFSET_P1]; i++) {
						ShaUtil.SHA512(buf, dataOffset, dataLength, destBuf, destOffset);
					}
					if (buf[(short) (ISO7816.OFFSET_P2)] != 0) {
						destOffset = 0;
						resultLength = (short) (dataOffset + dataLength);
					}
					break;
				case (byte) 0x80:// backupRegisterData
					// need long buf to store data
					buf = longBuf;
					Util.arrayFillNonAtomic(longBuf, Common.OFFSET_ZERO, (short) longBuf.length,
							(byte) 0);
					CardInfo.checkWalletStatusEqual(Common.WALLET_CREATED);
					if (storeInterface.isDataBackup()) {
						ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
					}
					short length = BackupController.backup(buf, dataOffset);
					length = EcdhUtil.encryptAES(buf, dataOffset, length, buf, dataOffset,
							KeyStore.getAESKey(KeyStore.KEY_SE_ENC));
					// add checksum
					length += ShaUtil.SHA256(buf, dataOffset, length, buf,
							(short) (dataOffset + length));
					for (byte seqNo = 0;; seqNo++) {
						if (length > 250) {
							Util.arrayCopyNonAtomic(buf, (short) (dataOffset + seqNo * 250),
									APDU.getCurrentAPDUBuffer(), (short) 0, (short) (250));
							storeInterface.setData(APDU.getCurrentAPDUBuffer(), (short) 0,
									(short) 250, seqNo, false);
							length -= 250;
						} else {
							Util.arrayCopyNonAtomic(buf, (short) (dataOffset + seqNo * 250),
									APDU.getCurrentAPDUBuffer(), (short) 0, length);
							storeInterface.setData(APDU.getCurrentAPDUBuffer(), (short) 0, length,
									seqNo, true);
							break;
						}
					}
					break;
				case (byte) 0x82:// recoverRegisterData
					buf = longBuf;
					Util.arrayFillNonAtomic(longBuf, Common.OFFSET_ZERO, (short) longBuf.length,
							(byte) 0);
					if (storeInterface.isDataBackup()) {
						short dataLen = storeInterface.getDataLength();
						short totalSeq = MathUtil.ceil(dataLen, (short) 250);
						short totalLen = 0;
						for (byte seqNo = 0; seqNo < totalSeq; seqNo++) {
							processLength = storeInterface.getData(APDU.getCurrentAPDUBuffer(),
									(short) 0, seqNo);
							Util.arrayCopyNonAtomic(APDU.getCurrentAPDUBuffer(), (short) 0, buf,
									(short) (dataOffset + totalLen), processLength);
							totalLen += processLength;
						}
						resultLength = EcdhUtil.decryptAES(buf, dataOffset, totalLen, buf,
								dataOffset, KeyStore.getAESKey(KeyStore.KEY_SE_ENC));
						BackupController.recover(buf, dataOffset, resultLength);
						storeInterface.reset();
					} else {
						ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
					}
					resultLength = 0;
					break;
				case (byte) 0x84:// resetRegisterData
					Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
					dataLength -= 92;
					storeInterface.reset();
					break;
				case (byte) 0x86:// getRegisterDataStatus
					if (!storeInterface.isDataBackup()) {
						destBuf[(short) (destOffset)] = 0;
					} else {
						destBuf[(short) (destOffset)] = 1;
					}
					resultLength = 1;
					break;
				// Disabled: it now returns SW_INS_NOT_SUPPORTED; the CoolSeed backup replaces it.
				// case (byte) 0x88: {
				// 	// backup data to backup card
				// 	short cardIdOffset = dataOffset;
				// 	short cardIdLength = Util.makeShort(buf[cardIdOffset++], buf[cardIdOffset++]);
				// 	Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
				// 	byte[] backCardPublicKey = WorkCenter.getWorkspaceArray(WorkCenter.WORK);
				// 	short backCardPublicKeyOffset =
				// 			WorkCenter.getWorkspaceOffset(Common.LENGTH_PUBLICKEY);
				// 	UniqueImplement.deriveBackupCardKey(buf, cardIdOffset, cardIdLength,
				// 			backCardPublicKey, backCardPublicKeyOffset);
				// 	buf = longBuf;
				// 	Util.arrayFillNonAtomic(longBuf, Common.OFFSET_ZERO, (short) longBuf.length,
				// 			(byte) 0);
				// 	resultLength = BackupController.backup(destBuf, destOffset);
				// 	resultLength = EcdhUtil.encrypt(destBuf, destOffset, resultLength,
				// 			backCardPublicKey, backCardPublicKeyOffset, destBuf, destOffset);
				// 	WorkCenter.release(WorkCenter.WORK, Common.LENGTH_PUBLICKEY);
				// 	break;
				// }
				// Disabled: recovering from a main card is the backup card's command. A Pro card never
				// sets KEY_SE_BACKUP, so it cannot decrypt the data; it now returns
				// SW_INS_NOT_SUPPORTED.
				// case (byte) 0x8A: {
				// 	// recover data from main card
				// 	if (DeviceManager.isPaired()) {
				// 		ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
				// 	}
				// 	short processtLength = EcdhUtil.decrypt(buf, dataOffset, dataLength, destBuf,
				// 			destOffset, KeyStore.getPrivKey(KeyStore.KEY_SE_BACKUP));
				// 	BackupController.recover(destBuf, destOffset, processtLength);
				// 	break;
				// }
				case (byte) 0xAC:// setScript
					CardInfo.set(CardInfo.TRANSCATION_STATE, Common.STATE_PREPARE);
					ScriptInterpreter.setScript(buf, dataOffset, dataLength);
					CardInfo.set(CardInfo.SIGN_AESKEY_VALID, false);
					break;
				case (byte) 0xA2:// txPrepScript
					UniqueImplement.checkState(Common.STATE_PREPARE);
					Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
					dataLength -= 92;
					if (buf[ISO7816.OFFSET_P1] == 0) {
						short pathLength = buf[dataOffset];
						Util.arrayCopyNonAtomic(buf, dataOffset, path, Common.OFFSET_ZERO,
								(short) (pathLength + 1));

						dataOffset = (short) (dataOffset + 1 + pathLength);
						dataLength = (short) (dataLength - 1 - pathLength);
					}
					resultLength = ScriptInterpreter.setArgument(buf, dataOffset, dataLength,
							buf[ISO7816.OFFSET_P1], buf[ISO7816.OFFSET_P2]);

					if (resultLength != 0) {
						ScriptInterpreter.execute();
						short pathLength = path[Common.OFFSET_ZERO];
						processLength = ScriptInterpreter.signTransaction(path, Common.OFFSET_ONE,
								pathLength, buf, dataOffset);

						// encrypt sign result for APP
						if (!CardInfo.is(CardInfo.SIGN_AESKEY_VALID)) {
							NonceUtil.randomNonce(signAesKey, Common.OFFSET_ZERO, (short) 32);
							CardInfo.set(CardInfo.SIGN_AESKEY_VALID, true);
						}
						resultLength = EcdhUtil.encryptAES(buf, dataOffset, processLength, destBuf,
								destOffset, KeyUtil.getAesKey(signAesKey, Common.OFFSET_ZERO));
					}
					break;
				case (byte) 0xA4:// txPrepUTXO
				{
					UniqueImplement.checkState(Common.STATE_PREPARE);
					Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
					dataLength -= 92;
					short pathLength = buf[dataOffset];
					processLength = ScriptInterpreter.signUtxoTransaction(buf,
							(short) (dataOffset + 1 + pathLength), buf, (short) (dataOffset + 1),
							pathLength, buf[ISO7816.OFFSET_P1], buf, dataOffset);
					// encrypt sign result for APP
					if (!CardInfo.is(CardInfo.SIGN_AESKEY_VALID)) {
						NonceUtil.randomNonce(signAesKey, Common.OFFSET_ZERO, (short) 32);
						CardInfo.set(CardInfo.SIGN_AESKEY_VALID, true);
					}
					resultLength = EcdhUtil.encryptAES(buf, dataOffset, processLength, destBuf,
							destOffset, KeyUtil.getAesKey(signAesKey, Common.OFFSET_ZERO));
					break;
				}
				case (byte) 0xA6:// getTransaction
					resultLength = ScriptInterpreter.getTransaction(destBuf, destOffset);
					break;
				case (byte) 0xA8: {
					// txPrepSegmentData
					// data: [sign data][key]
					// P2: key length
					UniqueImplement.checkState(Common.STATE_PREPARE);
					Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
					dataLength -= 92;
					// Only update transaction when first chunk is reaching.
					boolean shouldUpdateTransaction = buf[ISO7816.OFFSET_P1] == 0;
					byte keyLength = buf[ISO7816.OFFSET_P2];
					dataLength = (short) (dataLength - keyLength);
					short keyOffset = (short) (dataOffset + dataLength);
					short pathLength = path[Common.OFFSET_ZERO];

					processLength = ScriptInterpreter.signSegmentData(buf, dataOffset, dataLength,
							path, Common.OFFSET_ONE, pathLength, buf, keyOffset, keyLength, buf,
							dataOffset, shouldUpdateTransaction);
					if (processLength != 0) {
						if (!CardInfo.is(CardInfo.SIGN_AESKEY_VALID)) {
							NonceUtil.randomNonce(signAesKey, Common.OFFSET_ZERO, (short) 32);
							CardInfo.set(CardInfo.SIGN_AESKEY_VALID, true);
						}
						resultLength = EcdhUtil.encryptAES(buf, dataOffset, processLength, destBuf,
								destOffset, KeyUtil.getAesKey(signAesKey, Common.OFFSET_ZERO));
					}
					break;
				}
				case (byte) 0xAA: {
					// txPrepUTXOSegmentData
					// data: [pathLength][path][sign data][key]
					// P2: key length
					UniqueImplement.checkState(Common.STATE_PREPARE);
					Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
					dataLength -= 92;
					// Only update transaction when first chunk is reaching.
					boolean shouldUpdateTransaction = buf[ISO7816.OFFSET_P1] == 0;
					byte keyLength = buf[ISO7816.OFFSET_P2];
					short pathLength = buf[dataOffset];
					Util.arrayCopyNonAtomic(buf, dataOffset, path, Common.OFFSET_ZERO,
							(short) (pathLength + 1));

					dataOffset = (short) (dataOffset + 1 + pathLength);
					dataLength = (short) (dataLength - 1 - pathLength - keyLength);
					short keyOffset = (short) (dataOffset + dataLength);

					if (ScriptInterpreter.hasUtxoSection()) {
						processLength = ScriptInterpreter.signUtxoSection(buf, dataOffset,
								dataLength, path, Common.OFFSET_ONE, pathLength, keyLength,
								shouldUpdateTransaction, buf, dataOffset);
					} else {
						processLength = ScriptInterpreter.signSegmentData(buf, dataOffset,
								dataLength, path, Common.OFFSET_ONE, pathLength, buf, keyOffset,
								keyLength, buf, dataOffset, shouldUpdateTransaction);
					}
					if (processLength != 0) {
						if (!CardInfo.is(CardInfo.SIGN_AESKEY_VALID)) {
							NonceUtil.randomNonce(signAesKey, Common.OFFSET_ZERO, (short) 32);
							CardInfo.set(CardInfo.SIGN_AESKEY_VALID, true);
						}

						resultLength = EcdhUtil.encryptAES(buf, dataOffset, processLength, destBuf,
								destOffset, KeyUtil.getAesKey(signAesKey, Common.OFFSET_ZERO));
					}
					break;
				}
				case (byte) 0xB1:// startCoolSeedExport
					Check.verifyCommand(buf, (short) 0, dataOffset, dataLength);
					dataLength -= 92;
					CoolSeedBackup.startExport(buf, dataOffset, dataLength);
					break;
				case (byte) 0xB2:// getCoolSeedSegment
					resultLength = CoolSeedBackup.getSegment(buf[ISO7816.OFFSET_P1], destBuf,
							COOLSEED_WORK_OFFSET, destBuf, destOffset);
					break;
				case (byte) 0xB3:// confirmCoolSeedExport
					CoolSeedBackup.confirmExport(buf, dataOffset, dataLength, destBuf,
							COOLSEED_WORK_OFFSET);
					break;
				case (byte) 0xB5:// importCoolSeedSegment
					CoolSeedBackup.importSegment(buf, dataOffset, dataLength, destBuf,
							COOLSEED_WORK_OFFSET);
					break;
				case (byte) 0xCA:// Get card id from storage applet
					resultLength = storeInterface.getCardId(APDU.getCurrentAPDUBuffer(), (short) 0);
					Util.arrayCopyNonAtomic(APDU.getCurrentAPDUBuffer(), (short) 0, destBuf,
							destOffset, resultLength);
					break;
				case (byte) 0xE0: {
					if (dataLength < 2) {
						ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
					}
					short secretLength = Util.getShort(buf, dataOffset);
					short requireShares = (short) (buf[ISO7816.OFFSET_P1] & 0x00ff);
					short totalShares = (short) (buf[ISO7816.OFFSET_P2] & 0x00ff);
					// The secret must be inside the received data. Shamir checks
					// that the split fits its workspace.
					if (secretLength < 0 || secretLength > (short) (dataLength - 2)) {
						ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
					}
					if (requireShares < 1 || requireShares > totalShares) {
						ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
					}
					resultLength = Shamir.separate(buf, (short) (dataOffset + 2), secretLength,
							totalShares, requireShares, destBuf, destOffset);
					break;
				}
				case (byte) 0xE2: {
					short requireShares = (short) (buf[ISO7816.OFFSET_P1] & 0x00ff);
					if (requireShares < 1) {
						ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
					}
					// Shamir checks the share length and its workspace.
					resultLength = Shamir.derive(buf, dataOffset, dataLength, requireShares,
							destBuf, destOffset);
					break;
				}
				case (byte) 0xFF:
					JCSystem.requestObjectDeletion();
					break;
				default:
					// good practice: If you don't know the INStruction, say so:
					ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
			}
		} catch (CryptoException ce) {
			ISOException.throwIt((short) (ISO7816.SW_UNKNOWN | ce.getReason()));
		}
		apdu.setOutgoing();
		apdu.setOutgoingLength(resultLength);
		apdu.sendBytesLong(destBuf, destOffset, resultLength);
	}

	/*
	 * 8058: makes a new one-time key and returns its public key, signed with
	 * KEY_SE_TRANS. The key lives in RAM until decryptWithOneTimeKey uses it,
	 * the next 8058 replaces it, or the applet is deselected.
	 */
	private short issueOneTimeKey(byte[] buf, short dataOffset, short dataLength,
			short destOffset) {
		// data = challenge(16B)
		// return = type(1B) || one-time public key(65B) || DER signature
		if (dataLength != LENGTH_CHALLENGE) {
			ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
		}
		// The card id is read through the APDU buffer, which may be
		// where the challenge is, so keep a copy.
		byte[] work = WorkCenter.getWorkspaceArray(WorkCenter.WORK);
		short challengeOffset = WorkCenter.getWorkspaceOffset(
				(short) (LENGTH_CHALLENGE + Common.LENGTH_SHA256));
		short digestOffset = (short) (challengeOffset + LENGTH_CHALLENGE);
		Util.arrayCopyNonAtomic(buf, dataOffset, work, challengeOffset,
				LENGTH_CHALLENGE);

		// A new key replaces the previous one.
		oneTimeKey[ONE_TIME_KEY_READY] = 0;
		do {
			NonceUtil.randomNonce(oneTimeKey, Common.OFFSET_ZERO,
					Common.LENGTH_PRIVATEKEY);
		} while (!Secp256k1.isWithinCurveOrder(oneTimeKey, Common.OFFSET_ZERO));

		destBuf[destOffset] = ONE_TIME_KEY_TYPE;
		short publicKeyOffset = (short) (destOffset + 1);
		KeyUtil.sharedSecret(KeyUtil.getPrivKey(oneTimeKey, Common.OFFSET_ZERO),
				Secp256k1.G, Common.OFFSET_ZERO, destBuf, publicKeyOffset);

		byte[] cardId = APDU.getCurrentAPDUBuffer();
		short cardIdLength = storeInterface.getCardId(cardId, Common.OFFSET_ZERO);
		ShaUtil.m_sha_256.update(oneTimeKeyLabel, Common.OFFSET_ZERO,
				(short) oneTimeKeyLabel.length);
		ShaUtil.m_sha_256.update(cardId, Common.OFFSET_ZERO, cardIdLength);
		ShaUtil.m_sha_256.update(work, challengeOffset, LENGTH_CHALLENGE);
		ShaUtil.m_sha_256.doFinal(destBuf, publicKeyOffset, Common.LENGTH_PUBLICKEY,
				work, digestOffset);

		short signatureOffset = (short) (publicKeyOffset + Common.LENGTH_PUBLICKEY);
		short resultLength = SignUtil.sign(work, digestOffset, Common.LENGTH_SHA256,
				KeyStore.getPrivKey(KeyStore.KEY_SE_TRANS), destBuf, signatureOffset);
		resultLength += (short) (1 + Common.LENGTH_PUBLICKEY);
		WorkCenter.release(WorkCenter.WORK,
				(short) (LENGTH_CHALLENGE + Common.LENGTH_SHA256));
		oneTimeKey[ONE_TIME_KEY_READY] = 1;
		return resultLength;
	}

	/*
	 * Decrypts an ECIES payload with the one-time key from 8058. The key is
	 * good for one attempt: it is cleared whether the decryption succeeds or
	 * not, so a recorded payload cannot be decrypted later.
	 */
	private short decryptWithOneTimeKey(byte[] buf, short offset, short length, byte[] destBuf,
			short destOffset) {
		if (oneTimeKey[ONE_TIME_KEY_READY] != 1) {
			ISOException.throwIt(ErrorMessage.ONE_TIME_KEY_NOT_READY);
		}
		oneTimeKey[ONE_TIME_KEY_READY] = 0;
		try {
			return EcdhUtil.decrypt(buf, offset, length, destBuf, destOffset,
					KeyUtil.getPrivKey(oneTimeKey, Common.OFFSET_ZERO));
		} finally {
			// Whatever is thrown, the key does not survive the attempt.
			clearOneTimeKey();
		}
	}

	/*
	 * Byte length of the index id data selected by P1 (number of 3-byte
	 * entries; 0 means the first 4). Rejects a count beyond the stored table.
	 */
	private static short indexIdLength(byte p1) {
		short count = (short) (p1 & 0x00FF);
		if (count == 0) {
			count = 4;
		}
		short length = (short) (count * 3);
		if (length > CardInfo.LENGTH_INDEX_ID) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
		}
		return length;
	}

	private void clearOneTimeKey() {
		Util.arrayFillNonAtomic(oneTimeKey, Common.OFFSET_ZERO, (short) oneTimeKey.length,
				(byte) 0);
		// KeyUtil's key objects still hold the private key and the AES key
		// derived from it: overwrite both with a constant (Secp256k1.B is
		// used as 32 fixed bytes, not as a curve parameter).
		KeyUtil.getPrivKey(Secp256k1.B, Common.OFFSET_ZERO);
		KeyUtil.getAesKey(Secp256k1.B, Common.OFFSET_ZERO);
	}

	/*
	 * A reply is encrypted to a one-time public key that the app puts in its
	 * signed request, so a recorded reply cannot be decrypted with the app's
	 * pairing key.
	 */
	private static void checkAppOneTimeKey(byte[] buf, short offset, short length) {
		if (length != Common.LENGTH_PUBLICKEY) {
			ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
		}
		if (buf[offset] != (byte) 0x04) {
			ISOException.throwIt(ErrorMessage.APP_ONE_TIME_KEY_INVALID);
		}
		// Run a key agreement now, so a point that is not on the curve is
		// rejected before the command changes any state (801A sets a new
		// pairing password, 802C grants the authorization). The private key
		// does not matter and the result is not used: Secp256k1.B is only a
		// constant that is a valid scalar.
		byte[] work = WorkCenter.getWorkspaceArray(WorkCenter.WORK);
		short workOffset = WorkCenter.getWorkspaceOffset(Common.LENGTH_PUBLICKEY);
		try {
			KeyUtil.sharedSecret(KeyUtil.getPrivKey(Secp256k1.B, Common.OFFSET_ZERO), buf,
					offset, work, workOffset);
		} catch (CryptoException e) {
			ISOException.throwIt(ErrorMessage.APP_ONE_TIME_KEY_INVALID);
		}
		WorkCenter.release(WorkCenter.WORK, Common.LENGTH_PUBLICKEY);
	}

	// Commands from the backend over the GP secure channel (CLA 84), and the
	// handshake that opens it
	private void processSecure(APDU apdu) {
		byte[] buf = apdu.getBuffer();
		// Set once the C-MAC of a command is verified, until its response is sent
		boolean unwrapped = false;
		try {
			switch (buf[ISO7816.OFFSET_INS]) {
				case SecureSession.INS_INITIALIZE_UPDATE:
					SecureSession.initializeUpdate(apdu);
					break;
				case SecureSession.INS_EXTERNAL_AUTHENTICATE:
					SecureSession.externalAuthenticate(apdu);
					break;
				case (byte) 0xB0: {
					// setCoolSeedKey: the CoolSeed key the backend verified
					short length = SecureSession.unwrap(apdu);
					unwrapped = true;
					CoolSeedBackup.setCoolSeedKey(buf, ISO7816.OFFSET_CDATA, length);
					unwrapped = false;
					SecureSession.send(apdu, (short) 0);
					break;
				}
				case (byte) 0xB4: {
					// getRestoreKey: the R-MAC shows the backend the key is this card's
					SecureSession.unwrap(apdu);
					unwrapped = true;
					SecureSession.requireRMac();
					short length = CoolSeedBackup.newRestoreKey(buf, Common.OFFSET_ZERO);
					unwrapped = false;
					SecureSession.send(apdu, length);
					break;
				}
				default:
					ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
			}
		} catch (ISOException e) {
			// Read first: the JCRE reuses one ISOException instance
			short reason = e.getReason();
			if (unwrapped) {
				SecureSession.abort(buf, reason);
			}
			ISOException.throwIt(reason);
		} catch (Exception e) {
			if (unwrapped) {
				SecureSession.abort(buf, ISO7816.SW_UNKNOWN);
			}
			// Anything else is reported as 6F00.
			ISOException.throwIt(ISO7816.SW_UNKNOWN);
		}
	}

	public final void uninstall() {
		// Ed25519.uninit();
		ScriptInterpreter.uninit();
		KeyManager.uninit();
		Bip39.uninit();
		DeviceManager.uninit();
		EcdhUtil.uninit();
		KeyUtil.uninit();
		NonceUtil.uninit();
		Sha3.uninit();
		Sha2.uninit();
		Blake2b.uninit();
		Blake3.uninit();
		ShaUtil.uninit();
		SignUtil.uninit();
		Ripemd.uninit();
		CardInfo.uninit();
		WorkCenter.uninit();
		FlowCounter.uninit();
		CoolSeedBackup.uninit();
		uninit();
		JCSystem.requestObjectDeletion();
	}

	public final void uninit() {
		longBuf = null;
		destBuf = null;
		nonce = null;
		signAesKey = null;
		oneTimeKey = null;
		appOneTimeKey = null;
		path = null;
		storeAppAid = null;
		storeInterface = null;
	}
}
