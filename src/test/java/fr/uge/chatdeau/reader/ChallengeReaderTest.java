package fr.uge.chatdeau.reader;

import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.*;

public class ChallengeReaderTest {

    private static ByteBuffer encode(byte fill) {
        var bb = ByteBuffer.allocate(256);
        for (int i = 0; i < 256; i++) bb.put(fill);
        return bb;
    }

    @Test
    void simple() {
        var bb = encode((byte) 0);
        var cr = new ChallengeReader();
        assertEquals(Reader.ProcessStatus.DONE, cr.process(bb));
        assertEquals(256, cr.get().cipher().remaining());
    }

    @Test
    void content() {
        var bb = ByteBuffer.allocate(256);
        for (int i = 0; i < 128; i++) bb.put((byte) 1);
        for (int i = 0; i < 128; i++) bb.put((byte) 2);
        var cr = new ChallengeReader();
        assertEquals(Reader.ProcessStatus.DONE, cr.process(bb));
        var cipher = cr.get().cipher().duplicate();
        for (int i = 0; i < 128; i++) assertEquals((byte) 1, cipher.get());
        for (int i = 0; i < 128; i++) assertEquals((byte) 2, cipher.get());
    }

    @Test
    void refill() {
        var full = ByteBuffer.allocate(256);
        for (int i = 0; i < 256; i++) full.put((byte) 9);
        full.flip();
        var small = ByteBuffer.allocate(3);
        var cr = new ChallengeReader();
        while (full.hasRemaining()) {
            while (full.hasRemaining() && small.hasRemaining()) small.put(full.get());
            if (full.hasRemaining()) assertEquals(Reader.ProcessStatus.REFILL, cr.process(small));
            else assertEquals(Reader.ProcessStatus.DONE, cr.process(small));
        }
        assertEquals(256, cr.get().cipher().remaining());
    }

    @Test
    void reset() {
        var bb = ByteBuffer.allocate(512);
        for (int i = 0; i < 256; i++) bb.put((byte) 1);
        for (int i = 0; i < 256; i++) bb.put((byte) 2);
        var cr = new ChallengeReader();
        assertEquals(Reader.ProcessStatus.DONE, cr.process(bb));
        assertEquals((byte) 1, cr.get().cipher().duplicate().get(0));
        cr.reset();
        assertEquals(Reader.ProcessStatus.DONE, cr.process(bb));
        assertEquals((byte) 2, cr.get().cipher().duplicate().get(0));
    }

    @Test
    void errorGet() {
        assertThrows(IllegalStateException.class, new ChallengeReader()::get);
    }
}