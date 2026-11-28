package fr.uge.chatdeau.protocol;

import fr.uge.chatdeau.UGEncrypt;
import fr.uge.chatdeau.UGEncrypt.PublicKeyRSA;

import java.nio.ByteBuffer;

public record RemoveNodePacket(PublicKeyRSA leaverKey) implements Packet {
    @Override
    public int encodedSize() {
        var buf = ByteBuffer.allocate(UGEncrypt.MAX_PUBLIC_KEY_SIZE);
        leaverKey.to(buf);
        buf.flip();
        return 5 + Short.BYTES + buf.remaining();
    }
}