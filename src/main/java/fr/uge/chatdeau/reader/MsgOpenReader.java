package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.UGEncrypt.PublicKeyRSA;
import fr.uge.chatdeau.protocol.MsgOpenPacket;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

public class MsgOpenReader implements Reader<MsgOpenPacket> {

    private enum State {
        WAITING_PATH_LEN,
        WAITING_PATH,
        WAITING_CURRENT_HOP,
        WAITING_MESSAGE,
        DONE, ERROR
    }

    private State state = State.WAITING_PATH_LEN;

    private final ShortReader pathLenReader = new ShortReader();
    private final PublicKeyReader keyReader = new PublicKeyReader();
    private final ShortReader currentHopReader = new ShortReader();
    private final StringReader messageReader = new StringReader();

    private int pathLen;
    private int pathRead;
    private final List<PublicKeyRSA> path = new ArrayList<>();
    private int currentHop;


    @Override
    public ProcessStatus process(ByteBuffer buffer) {
        if (state == State.DONE || state == State.ERROR) {
            throw new IllegalStateException();
        }

        if (state == State.WAITING_PATH_LEN) {
            switch (pathLenReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    pathLen = pathLenReader.get();
                    if (pathLen == 0) {
                        state = State.ERROR;
                        return ProcessStatus.ERROR;
                    }

                    state = State.WAITING_PATH;
                }
            }
        }

        if (state == State.WAITING_PATH) {
            while (pathRead < pathLen) {
                switch (keyReader.process(buffer)) {
                    case REFILL -> {
                        return ProcessStatus.REFILL;
                    }
                    case ERROR -> {
                        state = State.ERROR;
                        return ProcessStatus.ERROR;
                    }
                    case DONE -> {
                        path.add(keyReader.get());
                        keyReader.reset();
                        pathRead++;
                    }
                }
            }
            state = State.WAITING_CURRENT_HOP;
        }

        if (state == State.WAITING_CURRENT_HOP) {
            switch (currentHopReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    currentHop = currentHopReader.get();
                    if (currentHop >= pathLen) {
                        state = State.ERROR;
                        return ProcessStatus.ERROR;
                    }

                    state = State.WAITING_MESSAGE;
                }
            }
        }

        if (state == State.WAITING_MESSAGE) {
            switch (messageReader.process(buffer)) {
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
    public MsgOpenPacket get() {
        if (state != State.DONE) {
            throw new IllegalStateException();
        }
        return new MsgOpenPacket(List.copyOf(path), currentHop, messageReader.get());
    }

    @Override
    public void reset() {
        state = State.WAITING_PATH_LEN;
        pathLenReader.reset();
        keyReader.reset();
        currentHopReader.reset();
        messageReader.reset();
        path.clear();
        pathRead = 0;
        pathLen = 0;
        currentHop = 0;
    }

}
