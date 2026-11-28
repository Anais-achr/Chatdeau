package fr.uge.chatdeau.reader;

import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.*;

public class RejectReaderTest {

    @Test
    void simple() {
        var rr = new RejectReader();
        assertEquals(Reader.ProcessStatus.DONE, rr.process(ByteBuffer.allocate(0)));
        assertNotNull(rr.get());
    }

    @Test
    void reset() {
        var rr = new RejectReader();
        rr.process(ByteBuffer.allocate(0));
        rr.reset();
        assertEquals(Reader.ProcessStatus.DONE, rr.process(ByteBuffer.allocate(0)));
        assertNotNull(rr.get());
    }

    @Test
    void errorGetBeforeDone() {
        assertThrows(IllegalStateException.class, new RejectReader()::get);
    }

    @Test
    void errorProcessAfterDone() {
        var rr = new RejectReader();
        rr.process(ByteBuffer.allocate(0));
        assertThrows(IllegalStateException.class, () -> rr.process(ByteBuffer.allocate(0)));
    }
}