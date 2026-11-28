package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.protocol.LeaveNetworkConfirmPacket;
import fr.uge.chatdeau.protocol.Peer;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

public class LeaveNetworkConfirmReader implements Reader<LeaveNetworkConfirmPacket> {
    private enum State {
        WAIT_COUNT,
        WAIT_PEER,
        DONE,
        ERROR
    }

    private State state = State.WAIT_COUNT;
    private final ShortReader countReader = new ShortReader();
    private final PeerReader peerReader = new PeerReader();

    private int total;
    private int index;
    private final List<Peer> peers = new ArrayList<>();


    @Override
    public ProcessStatus process(ByteBuffer buffer) {
        if (state == State.DONE || state == State.ERROR) {
            throw new IllegalStateException();
        }

        if (state == State.WAIT_COUNT) {
            switch (countReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    total = countReader.get();
                    countReader.reset();
                    peers.clear();
                    index = 0;
                    if (total == 0) {
                        state = State.DONE;
                        return ProcessStatus.DONE;
                    }
                    peerReader.reset();
                    state = State.WAIT_PEER;
                }
            }
        }

        while (state == State.WAIT_PEER) {
            switch (peerReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    peers.add(peerReader.get());
                    index++;
                    if (index >= total) {
                        state = State.DONE;
                        return ProcessStatus.DONE;
                    }
                    peerReader.reset();
                }
            }
        }

        return ProcessStatus.ERROR;
    }

    @Override
    public LeaveNetworkConfirmPacket get() {
        if (state != State.DONE) {
            throw new IllegalStateException();
        }
        return new LeaveNetworkConfirmPacket(List.copyOf(peers));
    }

    @Override
    public void reset() {
        state = State.WAIT_COUNT;

        countReader.reset();
        peerReader.reset();

        total = 0;
        index = 0;

        peers.clear();
    }
}
