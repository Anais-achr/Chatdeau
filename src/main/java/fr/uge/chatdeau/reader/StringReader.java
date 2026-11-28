package fr.uge.chatdeau.reader;

import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

public class StringReader implements Reader<String> {

    public static final Charset UTF_8 = StandardCharsets.UTF_8;

    private enum State {
        DONE, WAITING_SIZE,
        WAITING_STRING, ERROR
    }

    private State state = State.WAITING_SIZE;
    private final IntReader intReader = new IntReader();
    private final ByteBuffer internalBuffer = ByteBuffer.allocate(1024);// write-mode
    private int size;
    private String value = null;

    @Override
    public ProcessStatus process(ByteBuffer buffer) {
        if (state == State.DONE || state == State.ERROR) {
            throw new IllegalStateException();
        }

        if (state == State.WAITING_SIZE) {
            switch (intReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    size = intReader.get();
                    intReader.reset();
                    if (size < 0 || size > 1024) {
                        state = State.ERROR;
                        return ProcessStatus.ERROR;
                    }
                    internalBuffer.clear();
                    internalBuffer.limit(size);
                    state = State.WAITING_STRING;
                }
            }
        }

        if (state == State.WAITING_STRING) {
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

            internalBuffer.flip();
            value = UTF_8.decode(internalBuffer).toString();
            state = State.DONE;
            return ProcessStatus.DONE;
        }

        return ProcessStatus.REFILL;
    }

    @Override
    public String get() {
        if (state != State.DONE) {
            throw new IllegalStateException();
        }
        return value;
    }

    @Override
    public void reset() {
        state = State.WAITING_SIZE;
        internalBuffer.clear();
        value = null;
    }
}
