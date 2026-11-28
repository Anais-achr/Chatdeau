package fr.uge.chatdeau.protocol;

import java.util.Arrays;
import java.util.Optional;

public enum PacketType {

    HELLO(0x01),
    CHALLENGE(0x02),
    RESPONSE(0x03),
    ACCEPT(0x04),
    REJECT(0x05),
    PEERS_UPDATE(0x06),
    MSG_OPEN(0x10),
    MSG_SECURE(0x11),
    BYE(0x20),

    LEAVE_NETWORK_ASK(0x30),
    LEAVE_NETWORK_RESPONSE(0x31),
    LEAVE_NETWORK_CANCEL(0x32),
    LEAVE_NETWORK_CONFIRM(0x33),
    LEAVE_NETWORK_DONE(0x34),
    REMOVE_NODE(0x35);

    public final int value;

    PacketType(int value) {
        this.value = value;
    }

    /**
     * Retrouve un PacketType depuis un octet réseau.
     */
    public static Optional<PacketType> fromByte(int b) {
        return Arrays.stream(values()).filter(t -> t.value == b).findFirst();
    }
}