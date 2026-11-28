package fr.uge.chatdeau.reader;

import org.junit.jupiter.api.Test;
import java.nio.ByteBuffer;
import static org.junit.jupiter.api.Assertions.*;

public class ByteReaderTest {

    @Test
    void simpleReadMode() {
        var bb = ByteBuffer.allocate(4);
        bb.put((byte) 1).put((byte) 2).put((byte) 3).put((byte) 4);
        var br = new ByteReader(4);
        assertEquals(Reader.ProcessStatus.DONE, br.process(bb));
        var result = br.get();
        assertEquals(0, result.position());
        assertEquals(4, result.limit());
        assertEquals(4, result.remaining());
    }

    @Test
    void content() {
        var bb = ByteBuffer.allocate(3);
        bb.put((byte) 10).put((byte) 20).put((byte) 30);
        var br = new ByteReader(3);
        assertEquals(Reader.ProcessStatus.DONE, br.process(bb));
        var result = br.get();
        assertEquals((byte) 10, result.get());
        assertEquals((byte) 20, result.get());
        assertEquals((byte) 30, result.get());
    }

    @Test
    void partialFill() {
        var bb = ByteBuffer.allocate(8192);
        bb.put((byte) 1).put((byte) 2);
        var br = new ByteReader(4);
        assertEquals(Reader.ProcessStatus.REFILL, br.process(bb));
        bb.put((byte) 3).put((byte) 4);
        assertEquals(Reader.ProcessStatus.DONE, br.process(bb));
        assertEquals(4, br.get().remaining());
    }

    @Test
    void reset() {
        var bb = ByteBuffer.allocate(8);
        bb.put((byte) 1).put((byte) 2);
        var br = new ByteReader(2);
        assertEquals(Reader.ProcessStatus.DONE, br.process(bb));
        assertEquals((byte) 1, br.get().get(0));
        br.reset();
        bb.put((byte) 3).put((byte) 4);
        assertEquals(Reader.ProcessStatus.DONE, br.process(bb));
        assertEquals((byte) 3, br.get().get(0));
    }

    @Test
    void errorGetBeforeDone() {
        assertThrows(IllegalStateException.class, new ByteReader(4)::get);
    }

    @Test
    void errorProcessAfterDone() {
        var bb = ByteBuffer.allocate(4);
        bb.put((byte) 1).put((byte) 2).put((byte) 3).put((byte) 4);
        var br = new ByteReader(4);
        br.process(bb);
        assertThrows(IllegalStateException.class, () -> br.process(bb));
    }
}