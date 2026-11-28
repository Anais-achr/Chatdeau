package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.protocol.LeaveNetworkResponsePacket;

import java.nio.ByteBuffer;

public class LeaveNetworkResponseReader implements Reader<LeaveNetworkResponsePacket> {

    private enum State {
        WAIT_ANSWER,
        DONE,
        ERROR
    }

    private State state = State.WAIT_ANSWER;
    private final ByteReader answerReader = new ByteReader(1);
    private boolean accepted;

    @Override
    public ProcessStatus process(ByteBuffer buffer) {
        if (state == State.DONE || state == State.ERROR) {
            throw new IllegalStateException();
        }

        if (state == State.WAIT_ANSWER) {
            switch (answerReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    var answer = answerReader.get().get(0);
                    accepted = (answer == 1);
                    state = State.DONE;
                    return ProcessStatus.DONE;
                }
            }
        }
        return ProcessStatus.ERROR;
    }

    @Override
    public LeaveNetworkResponsePacket get() {
        if (state != State.DONE) {
            throw new IllegalStateException();
        }
        return new LeaveNetworkResponsePacket(accepted);
    }

    @Override
    public void reset() {
        state = State.WAIT_ANSWER;
        answerReader.reset();
        accepted = false;
    }
}
