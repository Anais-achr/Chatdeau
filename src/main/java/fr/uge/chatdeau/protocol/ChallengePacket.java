package fr.uge.chatdeau.protocol;

import java.nio.ByteBuffer;

public record ChallengePacket(ByteBuffer cipher) implements Packet {
    @Override
    public int encodedSize() {
        return 261;
    }
}