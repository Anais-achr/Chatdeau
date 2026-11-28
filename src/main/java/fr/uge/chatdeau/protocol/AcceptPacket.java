package fr.uge.chatdeau.protocol;

import fr.uge.chatdeau.PacketWriter;

import java.util.List;

public record AcceptPacket(List<Peer> peers) implements Packet {
    @Override
    public int encodedSize() {
        var size = 5 + Short.BYTES; // frameLen+opcode + peer_count
        for (var peer : peers) {
            size += PacketWriter.peerSize(peer);
        }
        return size;
    }
}

