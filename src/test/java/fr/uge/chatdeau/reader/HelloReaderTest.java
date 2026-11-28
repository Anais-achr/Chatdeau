package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.PacketWriter;
import fr.uge.chatdeau.UGEncrypt;
import fr.uge.chatdeau.protocol.PacketType;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.security.NoSuchAlgorithmException;

import static org.junit.jupiter.api.Assertions.*;

public class HelloReaderTest {

    private static final UGEncrypt.KeyPairRSA KP;

    static {
        try {
            KP = UGEncrypt.KeyPairRSA.generate();
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    private static ByteBuffer toWriteMode(ByteBuffer readMode) {
        var buf = ByteBuffer.allocate(readMode.remaining());
        buf.put(readMode.duplicate());
        return buf;
    }

    private ByteBuffer payload() {
        var frame = PacketWriter.hello(KP.publicKey(), 8080);
        var fr = new FrameReader();
        fr.process(toWriteMode(frame));
        return toWriteMode(fr.get().payload);
    }

    @Test
    void simple() {
        var hr = new HelloReader();
        assertEquals(Reader.ProcessStatus.DONE, hr.process(payload()));
        var p = hr.get();
        assertEquals(KP.publicKey(), p.pubKey());
        assertEquals(8080, p.port());
    }

    @Test
    void portValues() {
        for (int port : new int[]{1, 1024, 8080, 65535}) {
            var frame = PacketWriter.hello(KP.publicKey(), port);
            var fr = new FrameReader();
            fr.process(toWriteMode(frame));
            var hr = new HelloReader();
            hr.process(toWriteMode(fr.get().payload));
            assertEquals(port, hr.get().port());
        }
    }

    @Test
    void reset() {
        var hr = new HelloReader();
        var p1 = payload();
        var p2 = payload();
        hr.process(p1);
        assertEquals(8080, hr.get().port());
        hr.reset();
        hr.process(p2);
        assertEquals(8080, hr.get().port());
    }

    @Test
    void errorGet() {
        assertThrows(IllegalStateException.class, new HelloReader()::get);
    }
}