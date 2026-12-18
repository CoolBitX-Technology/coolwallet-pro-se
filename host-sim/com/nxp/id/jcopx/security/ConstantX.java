/*
 * Stand-in for NXP JCOPx ConstantX, so the simulator builds without the NXP
 * libraries. Only the constants the applet uses are declared; the values are
 * those of the JCOPx API.
 */
package com.nxp.id.jcopx.security;

public final class ConstantX {

    public static final short TRUE16 = (short) 0x5A5A;
    public static final short FALSE16 = (short) 0xA5A5;

    public ConstantX() {}
}
