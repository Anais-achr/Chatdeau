package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.protocol.ChallengePacket;

import java.nio.ByteBuffer;

/**
 * Parse le payload d'un paquet CHALLENGE.
 */
public class ChallengeReader implements Reader<ChallengePacket> {

    private final ByteReader cipherReader = new ByteReader(256);
    private boolean done = false;

    @Override
    public ProcessStatus process(ByteBuffer buffer) {
        if (done) {
            throw new IllegalStateException();
        }
        var status = cipherReader.process(buffer);
        if (status == ProcessStatus.DONE) done = true;
        return status;
    }

    @Override
    public ChallengePacket get() {
        if (!done) {
            throw new IllegalStateException();
        }
        return new ChallengePacket(cipherReader.get());
    }

    @Override
    public void reset() {
        done = false;
        cipherReader.reset();
    }
}