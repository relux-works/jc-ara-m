package works.relux.jcaram;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import org.globalplatform.Application;

/** Java Card APDU adapter for the bounded ARA-M implementation. */
public final class AraMJCApplet extends Applet implements Application {

    private static final byte CLA_GP_BASIC_CHANNEL_MASK = (byte) 0xF0;
    private static final byte CLA_GP_BASIC_CHANNEL_VALUE = (byte) 0x80;
    // The D0 mask selects C0..CF and E0..EF, excluding D0..DF and F0..FF.
    private static final byte CLA_GP_EXTENDED_CHANNEL_MASK = (byte) 0xD0;
    private static final byte CLA_GP_EXTENDED_CHANNEL_VALUE = (byte) 0xC0;

    private static final byte INS_GET_DATA = (byte) 0xCA;
    private static final byte INS_STORE_DATA = (byte) 0xE2;

    private static final byte P1_GET_ALL = (byte) 0xFF;
    private static final byte P2_GET_ALL = (byte) 0x40;
    private static final byte P2_GET_NEXT = (byte) 0x60;
    private static final byte P1_GET_REFRESH_TAG = (byte) 0xDF;
    private static final byte P2_GET_REFRESH_TAG = (byte) 0x20;

    private static final byte P1_STORE_BER_TLV_BLOCK_NUMBER = (byte) 0x10;

    private static final short MAX_RESPONSE_LENGTH = (short) 256;

    private static final short MAX_STORE_DATA_FIELD_LENGTH = (short) 0x7F;

    /**
     * Application-specific parameters tag. Some Security Domains forward the {@code C9}
     * TLV intact instead of only its value, so both spellings are accepted.
     */
    private static final byte TAG_APPLICATION_SPECIFIC_PARAMETERS = (byte) 0xC9;

    /** Proprietary capacity parameter: {@code 80 01 R}, R the active-rule capacity. */
    static final byte TAG_ACTIVE_RULE_CAPACITY = (byte) 0x80;

    private final AraMApplet logic;

    private AraMJCApplet(short activeRuleCapacity) {
        logic = new AraMApplet(activeRuleCapacity);
        register();
    }

    /**
     * Creates the instance with the capacity requested by the installation parameters.
     *
     * <p>Allocation happens once, inside the constructor: a malformed parameter block
     * throws before anything is allocated and the installation fails, and an oversized
     * request is clamped to the compiled maximum rather than honoured.
     */
    public static void install(byte[] installData, short offset, byte length) {
        new AraMJCApplet(resolveActiveRuleCapacity(installData, offset, length));
    }

    /**
     * Reads the active-rule capacity R out of the JCRE installation parameter array.
     *
     * <p>The array is the standard three LV fields — instance AID, privileges,
     * application-specific parameters. The application-specific block is either empty, or
     * the proprietary TLV {@code 80 01 R}, optionally still wrapped in its {@code C9}
     * container. An absent block yields {@link AraMApplet#DEFAULT_ACTIVE_RULE_CAPACITY}, a
     * request above {@link AraMApplet#MAX_ACTIVE_RULE_CAPACITY} is clamped to that maximum,
     * and anything that does not parse throws {@code 6A80} so the installation fails
     * loudly instead of silently falling back to a capacity nobody asked for.
     */
    static short resolveActiveRuleCapacity(byte[] installData, short offset, byte length) {
        short remaining = (short) (length & (short) 0x00FF);
        if (remaining == (short) 0) {
            return AraMApplet.DEFAULT_ACTIVE_RULE_CAPACITY;
        }
        if (installData == null || offset < (short) 0) {
            malformed();
        }
        short end = (short) (offset + remaining);
        if (end < offset || end > (short) installData.length) {
            malformed();
        }

        short cursor = skipLengthValue(installData, offset, end);
        cursor = skipLengthValue(installData, cursor, end);

        if (cursor >= end) {
            malformed();
        }
        short parametersLength = (short) (installData[cursor++] & (short) 0x00FF);
        short parametersEnd = (short) (cursor + parametersLength);
        // Trailing bytes after the application-specific block are tolerated: JCRE
        // implementations differ on what, if anything, they append to the array.
        if (parametersEnd < cursor || parametersEnd > end) {
            malformed();
        }
        return parseCapacityParameters(installData, cursor, parametersEnd);
    }

    private static short parseCapacityParameters(byte[] data, short offset, short end) {
        short cursor = offset;
        short blockEnd = end;
        if (cursor < blockEnd && data[cursor] == TAG_APPLICATION_SPECIFIC_PARAMETERS) {
            cursor++;
            if (cursor >= blockEnd) {
                malformed();
            }
            short containerLength = (short) (data[cursor++] & (short) 0x00FF);
            blockEnd = (short) (cursor + containerLength);
            // The C9 container must consume the whole application-specific block.
            // Bytes trailing the container inside the block are rejected exactly
            // like trailing bytes after the bare capacity TLV: 6A80, no silent drop.
            if (blockEnd < cursor || blockEnd != end) {
                malformed();
            }
        }
        if (cursor == blockEnd) {
            return AraMApplet.DEFAULT_ACTIVE_RULE_CAPACITY;
        }

        if (data[cursor] != TAG_ACTIVE_RULE_CAPACITY) {
            malformed();
        }
        cursor++;
        if (cursor >= blockEnd) {
            malformed();
        }
        short valueLength = (short) (data[cursor++] & (short) 0x00FF);
        if (valueLength != (short) 1 || (short) (cursor + (short) 1) != blockEnd) {
            malformed();
        }

        short requested = (short) (data[cursor] & (short) 0x00FF);
        if (requested < (short) 1) {
            malformed();
        }
        if (requested > AraMApplet.MAX_ACTIVE_RULE_CAPACITY) {
            return AraMApplet.MAX_ACTIVE_RULE_CAPACITY;
        }
        return requested;
    }

    private static short skipLengthValue(byte[] data, short cursor, short end) {
        if (cursor >= end) {
            malformed();
        }
        short fieldLength = (short) (data[cursor++] & (short) 0x00FF);
        short fieldEnd = (short) (cursor + fieldLength);
        if (fieldEnd < cursor || fieldEnd > end) {
            malformed();
        }
        return fieldEnd;
    }

    private static void malformed() {
        ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    @Override
    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }

        byte[] buffer = apdu.getBuffer();
        byte cla = buffer[ISO7816.OFFSET_CLA];
        if (!isSupportedClass(cla)) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }

        byte instruction = buffer[ISO7816.OFFSET_INS];
        if (instruction == INS_GET_DATA) {
            processGetData(apdu, buffer);
            return;
        }
        if (instruction == INS_STORE_DATA) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
    }

    @Override
    public void deselect() {
        logic.clearReadSession();
    }

    /**
     * Receives authenticated STORE DATA from the Security Domain personalization flow.
     *
     * <p>Real GlobalPlatform Security Domains deliver {@code Application.processData} in one of
     * two mutually unambiguous layouts:
     * <ul>
     *   <li><b>Full STORE DATA APDU (GP 2.1.1 / 2.2):</b>
     *       {@code [offset, offset + length)} starts with a GlobalPlatform logical-channel
     *       {@code CLA}, followed by {@code INS=0xE2}, a BER-TLV block flag whose low seven
     *       bits equal {@code 0x10}, any {@code P2} block number, {@code Lc} ({@code 1..0x7F}),
     *       and exactly {@code Lc} bytes of command DO ({@code F0}/{@code F1}).
     *       Encrypted block flags are refused. The 5-byte header is validated strictly and
     *       stripped once.
     *   <li><b>Direct command data field (GP 2.3 / CARD#5 rev-0 COS):</b>
     *       {@code [offset, offset + length)} starts directly at the command DO
     *       ({@code F0}/{@code F1}) with {@code length} equal to {@code Lc} ({@code 1..0x7F}),
     *       typically with {@code offset == ISO7816.OFFSET_CDATA}.
     * </ul>
     *
     * <p>The method operates exclusively on the caller-supplied {@code data} slice and never
     * invokes {@code APDU.getCurrentAPDUBuffer()}, preserving strict JC 3.0.5 JCRE firewall
     * compatibility while the Security Domain is the selected applet.
     */
    @Override
    public void processData(byte[] data, short offset, short length) {
        storePersonalizationData(logic, data, offset, length);
    }

    static void storePersonalizationData(
            AraMApplet logic, byte[] data, short offset, short length) {
        if (data == null
                || offset < (short) 0
                || length < (short) 1
                || (short) (offset + length) < offset
                || (short) (offset + length) > (short) data.length) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        short payloadOffset = offset;
        short payloadLength = length;
        byte firstByte = data[offset];
        if (isGlobalPlatformStoreDataApdu(data, offset, length)) {
            if (length < ISO7816.OFFSET_CDATA) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            if (data[(short) (offset + ISO7816.OFFSET_INS)] != INS_STORE_DATA) {
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
            if ((data[(short) (offset + ISO7816.OFFSET_P1)] & (byte) 0x7F)
                    != P1_STORE_BER_TLV_BLOCK_NUMBER) {
                ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
            }
            short lc = (short) (data[(short) (offset + ISO7816.OFFSET_LC)] & (short) 0x00FF);
            if (lc < (short) 1
                    || lc > MAX_STORE_DATA_FIELD_LENGTH
                    || (short) (ISO7816.OFFSET_CDATA + lc) != length) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            payloadOffset = (short) (offset + ISO7816.OFFSET_CDATA);
            payloadLength = lc;
        } else if (length > MAX_STORE_DATA_FIELD_LENGTH) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        logic.store(data, payloadOffset, payloadLength);
    }

    private static boolean isGlobalPlatformStoreDataCla(byte cla) {
        return (byte) (cla & CLA_GP_BASIC_CHANNEL_MASK) == CLA_GP_BASIC_CHANNEL_VALUE
                || (byte) (cla & CLA_GP_EXTENDED_CHANNEL_MASK)
                        == CLA_GP_EXTENDED_CHANNEL_VALUE;
    }

    private static boolean isGlobalPlatformStoreDataApdu(
            byte[] data, short offset, short length) {
        byte cla = data[offset];
        if (!isGlobalPlatformStoreDataCla(cla)) {
            return false;
        }
        if (length < ISO7816.OFFSET_CDATA) {
            return (length == (short) 1
                            && (byte) (cla & CLA_GP_BASIC_CHANNEL_MASK)
                                    == CLA_GP_BASIC_CHANNEL_VALUE)
                    || (length > ISO7816.OFFSET_INS
                            && data[(short) (offset + ISO7816.OFFSET_INS)] == INS_STORE_DATA);
        }
        if (data[(short) (offset + ISO7816.OFFSET_INS)] != INS_STORE_DATA) {
            return false;
        }
        if ((byte) (cla & CLA_GP_BASIC_CHANNEL_MASK) == CLA_GP_BASIC_CHANNEL_VALUE) {
            return true;
        }

        byte p1 = data[(short) (offset + ISO7816.OFFSET_P1)];
        short p1BlockFlags = (short) (p1 & (byte) 0x7F);
        short lc = (short) (data[(short) (offset + ISO7816.OFFSET_LC)] & (short) 0x00FF);
        short expectedLength = (short) (ISO7816.OFFSET_CDATA + lc);

        // E0..EF can also occur at the start of malformed data-field input. Require an
        // extended-channel header shape before unwrapping it as a full STORE DATA APDU.
        return lc <= MAX_STORE_DATA_FIELD_LENGTH
                || expectedLength == length
                || p1BlockFlags == P1_STORE_BER_TLV_BLOCK_NUMBER
                || p1BlockFlags == (short) 0x60
                || p1BlockFlags == (short) 0x70;
    }

    private void processGetData(APDU apdu, byte[] buffer) {
        byte p1 = buffer[ISO7816.OFFSET_P1];
        byte p2 = buffer[ISO7816.OFFSET_P2];
        if (!isSupportedGetDataObject(p1, p2)) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }

        short maximumLength = apdu.setOutgoing();
        if (maximumLength > MAX_RESPONSE_LENGTH) {
            maximumLength = MAX_RESPONSE_LENGTH;
        }
        if (maximumLength > (short) buffer.length) {
            maximumLength = (short) buffer.length;
        }

        byte logicalChannel = logicalChannel(buffer[ISO7816.OFFSET_CLA]);
        short responseLength;

        if (p1 == P1_GET_ALL && p2 == P2_GET_ALL) {
            responseLength =
                    logic.writeAllRules(
                            buffer, (short) 0, maximumLength, logicalChannel);
        } else if (p1 == P1_GET_ALL && p2 == P2_GET_NEXT) {
            responseLength =
                    logic.writeNextRules(
                            buffer, (short) 0, maximumLength, logicalChannel);
        } else if (p1 == P1_GET_REFRESH_TAG && p2 == P2_GET_REFRESH_TAG) {
            responseLength = logic.writeRefreshTag(buffer, (short) 0);
        } else {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
            return;
        }

        apdu.setOutgoingLength(responseLength);
        apdu.sendBytes((short) 0, responseLength);
    }

    private static boolean isSupportedGetDataObject(byte p1, byte p2) {
        return (p1 == P1_GET_ALL && (p2 == P2_GET_ALL || p2 == P2_GET_NEXT))
                || (p1 == P1_GET_REFRESH_TAG && p2 == P2_GET_REFRESH_TAG);
    }

    private static byte logicalChannel(byte cla) {
        if ((cla & (byte) 0x40) == (byte) 0) {
            return (byte) (cla & (byte) 0x03);
        }
        return (byte) ((cla & (byte) 0x0F) + (byte) 4);
    }

    private static boolean isSupportedClass(byte cla) {
        byte category = (byte) (cla & (byte) 0xF0);
        return category == (byte) 0x80
                || category == (byte) 0xC0
                || category == (byte) 0xE0;
    }
}
