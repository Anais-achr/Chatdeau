package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.protocol.Peer;
import fr.uge.chatdeau.protocol.PeersUpdatePacket;

import java.nio.ByteBuffer;

public class PeersUpdateReader implements Reader<PeersUpdatePacket> {

    private enum State {
        WAIT_ACTION,
        WAIT_KEY,
        WAIT_IP,
        WAIT_PORT,
        WAIT_NEIGHBORS,
        DONE,
        ERROR
    }

    private final ByteReader actionReader = new ByteReader(1);
    private final PublicKeyReader publicKeyReader = new PublicKeyReader();
    private final IpAddressReader ipAddressReader = new IpAddressReader();
    private final IntReader portReader = new IntReader();
    private final NeighborListReader neighborListReader = new NeighborListReader();

    private State state = State.WAIT_ACTION;

    private byte action;
    private Peer peer;

    @Override
    public ProcessStatus process(ByteBuffer buffer) {
        if (state == State.DONE || state == State.ERROR) throw new IllegalStateException();

        if (state == State.WAIT_ACTION) {
            switch (actionReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    action = actionReader.get().get(0);
                    if (action != PeersUpdatePacket.JOIN && action != PeersUpdatePacket.LEAVE) {
                        state = State.ERROR;
                        return ProcessStatus.ERROR;
                    }
                    state = State.WAIT_KEY;
                }
            }
        }

        if (state == State.WAIT_KEY) {
            switch (publicKeyReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    if (action == PeersUpdatePacket.LEAVE) {
                        peer = null;
                        state = State.DONE;
                        return ProcessStatus.DONE;
                    }
                    state = State.WAIT_IP;
                }
            }
        }

        if (state == State.WAIT_IP) {
            switch (ipAddressReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> state = State.WAIT_PORT;
            }
        }

        if (state == State.WAIT_PORT) {
            switch (portReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> state = State.WAIT_NEIGHBORS;
            }
        }

        if (state == State.WAIT_NEIGHBORS) {
            switch (neighborListReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    peer = new Peer(
                            publicKeyReader.get(),
                            ipAddressReader.get(),
                            portReader.get(),
                            neighborListReader.get()
                    );
                    state = State.DONE;
                    return ProcessStatus.DONE;
                }
            }
        }

        return ProcessStatus.ERROR;
    }

    @Override
    public PeersUpdatePacket get() {
        if (state != State.DONE) throw new IllegalStateException();
        return new PeersUpdatePacket(action, peer);
    }

    @Override
    public void reset() {
        state = State.WAIT_ACTION;
        action = 0;
        peer = null;
        actionReader.reset();
        publicKeyReader.reset();
        ipAddressReader.reset();
        portReader.reset();
        neighborListReader.reset();
    }
}
