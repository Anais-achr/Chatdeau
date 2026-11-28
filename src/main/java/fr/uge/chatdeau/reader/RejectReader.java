package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.protocol.RejectPaquet;

import java.nio.ByteBuffer;

public class RejectReader implements Reader<RejectPaquet> {

    private boolean done = false;

    @Override
    public ProcessStatus process(ByteBuffer buffer) {
        if (done) {
            throw new IllegalStateException();
        }
        done = true;
        return ProcessStatus.DONE;
    }

    @Override
    public RejectPaquet get() {
        if (!done) {
            throw new IllegalStateException();
        }
        return new RejectPaquet();
    }

    @Override
    public void reset() {
        done = false;
    }
}