package fr.uge.chatdeau.protocol;

import fr.uge.chatdeau.PacketWriter;

public record PeersUpdatePacket(byte action, Peer peer) implements Packet {
    public static final byte JOIN = 0x01;
    public static final byte LEAVE = 0x02;

    public boolean isJoin() {
        return action == JOIN;
    }

    public boolean isLeave() {
        return action == LEAVE;
    }

    @Override
    public int encodedSize() {
        return 5 + 1 + PacketWriter.peerSize(peer);
    }
}