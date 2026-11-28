package fr.uge.chatdeau.protocol;

import java.nio.ByteBuffer;

public record MsgSecurePacket(ByteBuffer blocs) implements Packet {
    @Override
    public int encodedSize() {
        return 5 + Short.BYTES + blocs.remaining();
    }
}
