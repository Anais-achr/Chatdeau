package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.protocol.PacketType;

import java.nio.ByteBuffer;
import java.util.Optional;

public class FrameReader implements Reader<Frame> {

    private enum State {WAITING_LEN, WAITING_TYPE, WAITING_PAYLOAD, DONE, ERROR}

    private State state = State.WAITING_LEN;
    private final IntReader intReader = new IntReader();
    private final ByteReader typeReader = new ByteReader(1);
    private ByteReader payloadReader;

    private int frameLen;
    private PacketType packetType;

    @Override
    public ProcessStatus process(ByteBuffer buffer) {
        if (state == State.DONE || state == State.ERROR) {
            throw new IllegalStateException();
        }

        if (state == State.WAITING_LEN) {
            switch (intReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    frameLen = intReader.get();
                    if (frameLen < 5) {
                        state = State.ERROR;
                        return ProcessStatus.ERROR;
                    }
                    state = State.WAITING_TYPE;
                }
            }
        }

        if (state == State.WAITING_TYPE) {
            switch (typeReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    Optional<PacketType> found = PacketType.fromByte(typeReader.get().get(0) & 0xFF);
                    if (found.isEmpty()) {
                        state = State.ERROR;
                        return ProcessStatus.ERROR;
                    }
                    packetType = found.get();

                    int payloadLen = frameLen - 5;
                    if (payloadLen == 0) { // cas de reject
                        state = State.DONE;
                        return ProcessStatus.DONE;
                    }
                    payloadReader = new ByteReader(payloadLen);
                    state = State.WAITING_PAYLOAD;
                }
            }
        }

        if (state == State.WAITING_PAYLOAD) {
            switch (payloadReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    state = State.DONE;
                    return ProcessStatus.DONE;
                }
            }
        }

        return ProcessStatus.ERROR;
    }


    @Override
    public Frame get() {
        if (state != State.DONE) {
            throw new IllegalStateException();
        }
        var payload = (payloadReader != null) ? payloadReader.get() : ByteBuffer.allocate(0);
        return new Frame(frameLen, packetType, payload);
    }

    @Override
    public void reset() {
        state = State.WAITING_LEN;
        payloadReader = null;
        frameLen = 0;
        packetType = null;
        intReader.reset();
        typeReader.reset();
    }
}
