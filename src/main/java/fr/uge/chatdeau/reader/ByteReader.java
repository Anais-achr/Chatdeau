package fr.uge.chatdeau.reader;


import java.nio.ByteBuffer;


public class ByteReader implements Reader<ByteBuffer> {

    private enum State {WAITING, DONE, ERROR}

    private final ByteBuffer internalBuffer;
    private State state = State.WAITING;

    public ByteReader(int n) {
        this.internalBuffer = ByteBuffer.allocate(n);
    }

    @Override
    public ProcessStatus process(ByteBuffer buffer) {
        if (state == State.DONE || state == State.ERROR) throw new IllegalStateException();

        buffer.flip();
        try {
            if (buffer.remaining() <= internalBuffer.remaining()) {
                internalBuffer.put(buffer);
            } else {
                int oldLimit = buffer.limit();
                buffer.limit(buffer.position() + internalBuffer.remaining());
                internalBuffer.put(buffer);
                buffer.limit(oldLimit);
            }
        } finally {
            buffer.compact();
        }

        if (internalBuffer.hasRemaining()) {
            return ProcessStatus.REFILL;
        }

        state = State.DONE;
        return ProcessStatus.DONE;
    }

    @Override
    public ByteBuffer get() {
        if (state != State.DONE) {
            throw new IllegalStateException();
        }
        return internalBuffer.flip();
    }

    @Override
    public void reset() {
        state = State.WAITING;
        internalBuffer.clear();
    }
}