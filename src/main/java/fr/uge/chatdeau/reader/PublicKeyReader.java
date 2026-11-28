package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.UGEncrypt.PublicKeyRSA;

import java.nio.ByteBuffer;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;

/**
 * Lit une clé publique RSA : [ key_len (2) | pub_key (DER, ≤ 400 oct) ]
 * Retourne directement un PublicKeyRSA utilisable pour encrypt()
 */
public class PublicKeyReader implements Reader<PublicKeyRSA> {

    private enum State {WAITING_LEN, WAITING_KEY, DONE, ERROR}

    private State state = State.WAITING_LEN;
    private final ShortReader shortReader = new ShortReader();
    private ByteReader keyReader;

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
                    int keyLen = shortReader.get();
                    if (keyLen == 0 || keyLen > 400) {
                        state = State.ERROR;
                        return ProcessStatus.ERROR;
                    }
                    keyReader = new ByteReader(keyLen);
                    state = State.WAITING_KEY;
                }
            }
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
                    state = State.DONE;
                    return ProcessStatus.DONE;
                }
            }
        }

        return ProcessStatus.ERROR;
    }

    @Override
    public PublicKeyRSA get() {
        if (state != State.DONE) throw new IllegalStateException();
        try {
            return PublicKeyRSA.from(keyReader.get());
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new AssertionError(e);
        }
    }

    @Override
    public void reset() {
        state = State.WAITING_LEN;
        shortReader.reset();
        keyReader = null;
    }
}