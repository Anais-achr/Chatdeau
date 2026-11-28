package fr.uge.chatdeau.protocol;

import fr.uge.chatdeau.PacketWriter;

import java.util.List;

public record LeaveNetworkConfirmPacket(List<Peer> newConnections) implements Packet {
    @Override
    public int encodedSize() {
        var size = 5 + Short.BYTES;
        for (var peer : newConnections) {
            size += PacketWriter.peerSize(peer);
        }
        return size;
    }
}