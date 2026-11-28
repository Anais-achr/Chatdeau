package fr.uge.chatdeau.reader;

import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.*;

public class ResponseReaderTest {

    private static ByteBuffer encode(byte fill) {
        var bb = ByteBuffer.allocate(32);
        for (int i = 0; i < 32; i++) bb.put(fill);
        return bb;
    }

    @Test
    void simple() {
        var bb = encode((byte) 0);
        var rr = new ResponseReader();
        assertEquals(Reader.ProcessStatus.DONE, rr.process(bb));
        assertEquals(32, rr.get().nonce().remaining());
    }

    @Test
    void content() {
        var bb = ByteBuffer.allocate(32);
        for (int i = 0; i < 32; i++) bb.put((byte) i);
        var rr = new ResponseReader();
        assertEquals(Reader.ProcessStatus.DONE, rr.process(bb));
        var nonce = rr.get().nonce().duplicate();
        for (int i = 0; i < 32; i++) assertEquals((byte) i, nonce.get());
    }

    @Test
    void refill() {
        var full = ByteBuffer.allocate(32);
        for (int i = 0; i < 32; i++) full.put((byte) 0xAA);
        full.flip();
        var small = ByteBuffer.allocate(4);
        var rr = new ResponseReader();
        while (full.hasRemaining()) {
            while (full.hasRemaining() && small.hasRemaining()) small.put(full.get());
            if (full.hasRemaining()) assertEquals(Reader.ProcessStatus.REFILL, rr.process(small));
            else assertEquals(Reader.ProcessStatus.DONE, rr.process(small));
        }
        var nonce = rr.get().nonce();
        assertEquals(32, nonce.remaining());
        while (nonce.hasRemaining()) assertEquals((byte) 0xAA, nonce.get());
    }

    @Test
    void reset() {
        var bb = ByteBuffer.allocate(64);
        for (int i = 0; i < 32; i++) bb.put((byte) 1);
        for (int i = 0; i < 32; i++) bb.put((byte) 2);
        var rr = new ResponseReader();
        assertEquals(Reader.ProcessStatus.DONE, rr.process(bb));
        assertEquals((byte) 1, rr.get().nonce().duplicate().get(0));
        rr.reset();
        assertEquals(Reader.ProcessStatus.DONE, rr.process(bb));
        assertEquals((byte) 2, rr.get().nonce().duplicate().get(0));
    }

    @Test
    void errorGet() {
        assertThrows(IllegalStateException.class, new ResponseReader()::get);
    }
}