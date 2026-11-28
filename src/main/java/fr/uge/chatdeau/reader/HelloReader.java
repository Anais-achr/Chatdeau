package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.UGEncrypt.PublicKeyRSA;
import fr.uge.chatdeau.protocol.HelloPacket;

import java.nio.ByteBuffer;

public class HelloReader implements Reader<HelloPacket> {

    private enum State {WAITING_KEY, WAITING_PORT, DONE, ERROR}

    private State state = State.WAITING_KEY;
    private final PublicKeyReader keyReader = new PublicKeyReader();
    private final IntReader portReader = new IntReader();
    private PublicKeyRSA pubKey;

    @Override
    public ProcessStatus process(ByteBuffer buffer) {
        if (state == State.DONE || state == State.ERROR) {
            throw new IllegalStateException();
        }

        if (state == State.WAITING_KEY) {
            switch (keyReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    pubKey = keyReader.get();
                    state = State.WAITING_PORT;
                }
            }
        }

        if (state == State.WAITING_PORT) {
            switch (portReader.process(buffer)) {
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
    public HelloPacket get() {
        if (state != State.DONE) {
            throw new IllegalStateException();
        }
        return new HelloPacket(pubKey, portReader.get());
    }

    @Override
    public void reset() {
        state = State.WAITING_KEY;
        keyReader.reset();
        portReader.reset();
        pubKey = null;
    }
}