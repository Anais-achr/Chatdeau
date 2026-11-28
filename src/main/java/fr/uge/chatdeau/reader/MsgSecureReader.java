package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.protocol.MsgSecurePacket;

import java.nio.ByteBuffer;

public class MsgSecureReader implements Reader<MsgSecurePacket> {

    private enum State {
        WAITING_NB_BLOCS,
        WAITING_BLOCS,
        DONE, ERROR
    }

    private State state = State.WAITING_NB_BLOCS;
    private final ShortReader nbBlocsReader = new ShortReader();
    private ByteReader blocsReader;

    @Override
    public ProcessStatus process(ByteBuffer buffer) {
        if (state == State.DONE || state == State.ERROR) throw new IllegalStateException();

        if (state == State.WAITING_NB_BLOCS) {
            switch (nbBlocsReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    int nbBlocs = nbBlocsReader.get();
                    if (nbBlocs <= 0) {
                        state = State.ERROR;
                        return ProcessStatus.ERROR;
                    }
                    blocsReader = new ByteReader(nbBlocs * 256);
                    state = State.WAITING_BLOCS;
                }
            }
        }

        if (state == State.WAITING_BLOCS) {
            switch (blocsReader.process(buffer)) {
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
    public MsgSecurePacket get() {
        if (state != State.DONE) throw new IllegalStateException();
        return new MsgSecurePacket(blocsReader.get());
    }

    @Override
    public void reset() {
        state = State.WAITING_NB_BLOCS;
        nbBlocsReader.reset();
        blocsReader = null;
    }
}