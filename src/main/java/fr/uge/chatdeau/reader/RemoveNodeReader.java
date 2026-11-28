package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.UGEncrypt;
import fr.uge.chatdeau.protocol.RemoveNodePacket;

import java.nio.ByteBuffer;

public class RemoveNodeReader implements Reader<RemoveNodePacket> {

    private enum State {
        WAIT_KEY,
        DONE,
        ERROR
    }

    private State state = State.WAIT_KEY;
    private final PublicKeyReader keyReader = new PublicKeyReader();
    private UGEncrypt.PublicKeyRSA leaverKey;

    @Override
    public ProcessStatus process(ByteBuffer buffer) {
        if (state == State.DONE || state == State.ERROR) {
            throw new IllegalStateException();
        }

        if (state == State.WAIT_KEY) {
            switch (keyReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    leaverKey = keyReader.get();
                    state = State.DONE;
                    return ProcessStatus.DONE;
                }
            }
        }
        return ProcessStatus.ERROR;
    }

    @Override
    public RemoveNodePacket get() {
        if (state != State.DONE) {
            throw new IllegalStateException();
        }
        return new RemoveNodePacket(leaverKey);
    }

    @Override
    public void reset() {
        state = State.WAIT_KEY;
        keyReader.reset();
        leaverKey = null;
    }
}
