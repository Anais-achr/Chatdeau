package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.UGEncrypt.PublicKeyRSA;
import fr.uge.chatdeau.protocol.Peer;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

public class PeerReader implements Reader<Peer> {

    private enum State {
        WAITING_KEY, WAITING_IP_LEN, WAITING_IP,
        WAITING_PORT, WAITING_NEIGHBORS, DONE, ERROR
    }

    private State state = State.WAITING_KEY;

    private final PublicKeyReader keyReader = new PublicKeyReader();
    private final ShortReader ipLenReader = new ShortReader();
    private final IntReader portReader = new IntReader();
    private final NeighborListReader neighborListReader = new NeighborListReader();

    private ByteReader ipBytesReader;

    private PublicKeyRSA pubKey;
    private String ip;
    private int port;
    private Peer peer;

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
                    state = State.WAITING_IP_LEN;
                }
            }
        }

        if (state == State.WAITING_IP_LEN) {
            switch (ipLenReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    int ipLen = ipLenReader.get();
                    ipLenReader.reset();
                    if (ipLen == 0) {
                        ip = null;
                        state = State.WAITING_PORT;
                    } else if (ipLen > 45) {
                        state = State.ERROR;
                        return ProcessStatus.ERROR;
                    } else {
                        ipBytesReader = new ByteReader(ipLen);
                        state = State.WAITING_IP;
                    }
                }
            }
        }

        if (state == State.WAITING_IP) {
            switch (ipBytesReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    ip = new String(ipBytesReader.get().array(), StandardCharsets.UTF_8);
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
                    port = portReader.get();
                    portReader.reset();
                    neighborListReader.reset();
                    state = State.WAITING_NEIGHBORS;
                }
            }
        }

        if (state == State.WAITING_NEIGHBORS) {
            switch (neighborListReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    peer = new Peer(pubKey, ip, port, neighborListReader.get());
                    state = State.DONE;
                    return ProcessStatus.DONE;
                }
            }
        }

        return ProcessStatus.ERROR;
    }

    @Override
    public Peer get() {
        if (state != State.DONE) throw new IllegalStateException();
        return peer;
    }

    @Override
    public void reset() {
        state = State.WAITING_KEY;
        keyReader.reset();
        pubKey = null;
        ipLenReader.reset();
        ipBytesReader = null;
        ip = null;
        portReader.reset();
        port = 0;
        neighborListReader.reset();
        peer = null;
    }
}