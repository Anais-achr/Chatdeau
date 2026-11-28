package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.protocol.PacketType;

import java.nio.ByteBuffer;

/**
 * Trame brute lue depuis le flux tcp
 */

public class Frame {

    public final int frameLen;
    public final PacketType type;
    public final ByteBuffer payload;

    public Frame(int frameLen, PacketType type, ByteBuffer payload) {
        this.frameLen = frameLen;
        this.type = type;
        this.payload = payload;
    }

    @Override
    public String toString() {
        return String.format("Frame[type=%s, frameLen=%d, payloadLen=%d]",
                type, frameLen, payload.remaining());
    }
}