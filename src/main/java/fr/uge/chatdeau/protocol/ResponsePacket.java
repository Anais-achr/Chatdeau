package fr.uge.chatdeau.protocol;

import java.nio.ByteBuffer;

public record ResponsePacket(ByteBuffer nonce) implements Packet {
    @Override
    public int encodedSize() { return 37; }
}