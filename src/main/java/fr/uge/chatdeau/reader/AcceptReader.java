package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.protocol.AcceptPacket;
import fr.uge.chatdeau.protocol.Peer;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

/**
 * Parse le payload d'un paquet ACCEPT.
 */
public class AcceptReader implements Reader<AcceptPacket> {

    private enum State {WAIT_COUNT, WAIT_PEER, DONE, ERROR}

    private State state = State.WAIT_COUNT;

    private final ShortReader peerCountReader = new ShortReader();
    private final PeerReader peerReader = new PeerReader();

    private int peerTotal;
    private int peerIndex;
    private final List<Peer> peers = new ArrayList<>();

    @Override
    public ProcessStatus process(ByteBuffer buffer) {
        if (state == State.DONE || state == State.ERROR) throw new IllegalStateException();

        if (state == State.WAIT_COUNT) {
            switch (peerCountReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    peerTotal = peerCountReader.get();
                    peerCountReader.reset();
                    peers.clear();
                    peerIndex = 0;
                    if (peerTotal == 0) {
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
                    peerIndex++;
                    if (peerIndex >= peerTotal) {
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
    public AcceptPacket get() {
        if (state != State.DONE) throw new IllegalStateException();
        return new AcceptPacket(List.copyOf(peers));
    }

    @Override
    public void reset() {
        state = State.WAIT_COUNT;
        peerCountReader.reset();
        peerTotal = 0;
        peerIndex = 0;
        peerReader.reset();
        peers.clear();
    }
}