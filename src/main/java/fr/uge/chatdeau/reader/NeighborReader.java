package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.protocol.Neighbor;

import java.nio.ByteBuffer;

public class NeighborReader implements Reader<Neighbor> {

    private final PublicKeyReader keyReader = new PublicKeyReader();
    private boolean done = false;

    @Override
    public ProcessStatus process(ByteBuffer buffer) {
        if (done) {
            throw new IllegalStateException();
        }
        var status = keyReader.process(buffer);
        if (status == ProcessStatus.DONE) done = true;
        return status;
    }

    @Override
    public Neighbor get() {
        if (!done) {
            throw new IllegalStateException();
        }
        return new Neighbor(keyReader.get());
    }

    @Override
    public void reset() {
        done = false;
        keyReader.reset();
    }
}