package fr.uge.chatdeau.reader;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

/**
 * Lit une adresse IP UTF-8 : [ ip_len (2) | ip (UTF-8) ]
 * ip_len == 0 alors  retourne null (cas LEAVE dans PEERS_UPDATE).
 * Longueur max : 45 octets taille max pour ipv6.
 */
public class IpAddressReader implements Reader<String> {

    private enum State {WAITING_LEN, WAITING_IP, DONE, ERROR}

    private State state = State.WAITING_LEN;
    private final ShortReader shortReader = new ShortReader();
    private ByteReader ipReader;
    private String value;

    @Override
    public ProcessStatus process(ByteBuffer buffer) {
        if (state == State.DONE || state == State.ERROR) throw new IllegalStateException();

        if (state == State.WAITING_LEN) {
            switch (shortReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    int ipLen = shortReader.get();
                    if (ipLen == 0) {
                        value = null;
                        state = State.DONE;
                        return ProcessStatus.DONE;
                    }
                    if (ipLen > 45) {
                        state = State.ERROR;
                        return ProcessStatus.ERROR;
                    }
                    ipReader = new ByteReader(ipLen);
                    state = State.WAITING_IP;
                }
            }
        }

        if (state == State.WAITING_IP) {
            switch (ipReader.process(buffer)) {
                case REFILL -> {
                    return ProcessStatus.REFILL;
                }
                case ERROR -> {
                    state = State.ERROR;
                    return ProcessStatus.ERROR;
                }
                case DONE -> {
                    value = new String(ipReader.get().array(), StandardCharsets.UTF_8);
                    state = State.DONE;
                    return ProcessStatus.DONE;
                }
            }
        }

        return ProcessStatus.ERROR;
    }

    @Override
    public String get() {
        if (state != State.DONE) {
            throw new IllegalStateException();
        }
        return value;
    }

    @Override
    public void reset() {
        state = State.WAITING_LEN;
        shortReader.reset();
        ipReader = null;
        value = null;
    }
}