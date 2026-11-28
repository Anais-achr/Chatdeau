package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.protocol.ResponsePacket;

import java.nio.ByteBuffer;

/**
 * Parse le payload d'un paquet RESPONSE.
 */
public class ResponseReader implements Reader<ResponsePacket> {

    private final ByteReader nonceReader = new ByteReader(32);
    private boolean done = false;

    @Override
    public ProcessStatus process(ByteBuffer buffer) {
        if (done) {
            throw new IllegalStateException();
        }
        var status = nonceReader.process(buffer);
        if (status == ProcessStatus.DONE) {
            done = true;
        }
        return status;
    }

    @Override
    public ResponsePacket get() {
        if (!done) {
            throw new IllegalStateException();
        }
        return new ResponsePacket(nonceReader.get());
    }

    @Override
    public void reset() {
        done = false;
        nonceReader.reset();
    }
}