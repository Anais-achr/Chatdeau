package fr.uge.chatdeau.reader;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import fr.uge.chatdeau.protocol.Neighbor;


/**
 * Lit une liste de N voisins : [ neighbor_count (2) | neighbors[] ]
 */
public class NeighborListReader implements Reader<List<Neighbor>> {

    private enum State {WAIT_COUNT, WAIT_NEIGHBOR, DONE, ERROR}

    private State state = State.WAIT_COUNT;
    private final ShortReader countReader = new ShortReader();
    private final NeighborReader neighborReader = new NeighborReader();

    private int neighborTotal;
    private int neighborIndex;
    private final List<Neighbor> neighbors = new ArrayList<>();

    @Override
    public ProcessStatus process(ByteBuffer buffer) {
        if (state == State.DONE || state == State.ERROR) throw new IllegalStateException();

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
                    neighborTotal = countReader.get();
                    countReader.reset();
                    neighbors.clear();
                    neighborIndex = 0;
                    if (neighborTotal == 0) {
                        state = State.DONE;
                        return ProcessStatus.DONE;
                    }
                    neighborReader.reset();
                    state = State.WAIT_NEIGHBOR;
                }
            }
        }

        while (state == State.WAIT_NEIGHBOR) {
            switch (neighborReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    neighbors.add(neighborReader.get());
                    neighborIndex++;
                    if (neighborIndex >= neighborTotal) {
                        state = State.DONE;
                        return ProcessStatus.DONE;
                    }
                    neighborReader.reset();
                }
            }
        }

        return ProcessStatus.ERROR;
    }

    @Override
    public List<Neighbor> get() {
        if (state != State.DONE) {
            throw new IllegalStateException();
        }
        return List.copyOf(neighbors);
    }

    @Override
    public void reset() {
        state = State.WAIT_COUNT;
        countReader.reset();
        neighborReader.reset();
        neighborTotal = 0;
        neighborIndex = 0;
        neighbors.clear();
    }
}