package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.UGEncrypt;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.security.NoSuchAlgorithmException;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

public class NeighborReaderTest {

    private static final UGEncrypt.KeyPairRSA KP1;
    private static final UGEncrypt.KeyPairRSA KP2;

    static {
        try {
            KP1 = UGEncrypt.KeyPairRSA.generate();
            KP2 = UGEncrypt.KeyPairRSA.generate();
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    private static ByteBuffer encodeKey(UGEncrypt.PublicKeyRSA key) {
        var keyBuf = ByteBuffer.allocate(UGEncrypt.MAX_PUBLIC_KEY_SIZE);
        key.to(keyBuf);
        keyBuf.flip();
        var bb = ByteBuffer.allocate(Short.BYTES + keyBuf.remaining());
        bb.putShort((short) keyBuf.remaining());
        bb.put(keyBuf);
        return bb; // write mode
    }

    private static ByteBuffer encodeNeighborList(List<UGEncrypt.PublicKeyRSA> keys) {
        var bufs = keys.stream().map(NeighborReaderTest::encodeKey).toList();
        int total = Short.BYTES + bufs.stream().mapToInt(ByteBuffer::position).sum();
        var bb = ByteBuffer.allocate(total);
        bb.putShort((short) keys.size());
        for (var b : bufs) {
            b.flip();
            bb.put(b);
        }
        return bb; // write mode
    }

    // NeighborReader tests
    @Test
    void neighborSimple() {
        var nr = new NeighborReader();
        assertEquals(Reader.ProcessStatus.DONE, nr.process(encodeKey(KP1.publicKey())));
        assertEquals(KP1.publicKey(), nr.get().publicKey());
    }

    @Test
    void neighborReset() {
        var nr = new NeighborReader();
        nr.process(encodeKey(KP1.publicKey()));
        nr.reset();
        nr.process(encodeKey(KP2.publicKey()));
        assertEquals(KP2.publicKey(), nr.get().publicKey());
    }

    @Test
    void neighborErrorGet() {
        assertThrows(IllegalStateException.class, new NeighborReader()::get);
    }

    // NeighborListReader tests
    @Test
    void emptyList() {
        var bb = ByteBuffer.allocate(Short.BYTES);
        bb.putShort((short) 0);
        var lr = new NeighborListReader();
        assertEquals(Reader.ProcessStatus.DONE, lr.process(bb));
        assertTrue(lr.get().isEmpty());
    }

    @Test
    void singleNeighbor() {
        var bb = encodeNeighborList(List.of(KP1.publicKey()));
        var lr = new NeighborListReader();
        assertEquals(Reader.ProcessStatus.DONE, lr.process(bb));
        assertEquals(1, lr.get().size());
        assertEquals(KP1.publicKey(), lr.get().get(0).publicKey());
    }

    @Test
    void twoNeighbors() {
        var bb = encodeNeighborList(List.of(KP1.publicKey(), KP2.publicKey()));
        var lr = new NeighborListReader();
        assertEquals(Reader.ProcessStatus.DONE, lr.process(bb));
        var result = lr.get();
        assertEquals(2, result.size());
        assertEquals(KP1.publicKey(), result.get(0).publicKey());
        assertEquals(KP2.publicKey(), result.get(1).publicKey());
    }

    @Test
    void neighborListReset() {
        var bb1 = encodeNeighborList(List.of(KP1.publicKey()));
        var bb2 = encodeNeighborList(List.of(KP2.publicKey()));
        var lr = new NeighborListReader();
        assertEquals(Reader.ProcessStatus.DONE, lr.process(bb1));
        assertEquals(KP1.publicKey(), lr.get().get(0).publicKey());
        lr.reset();
        assertEquals(Reader.ProcessStatus.DONE, lr.process(bb2));
        assertEquals(KP2.publicKey(), lr.get().get(0).publicKey());
    }
}