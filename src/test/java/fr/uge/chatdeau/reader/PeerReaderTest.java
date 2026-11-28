package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.UGEncrypt;
import fr.uge.chatdeau.PacketWriter;
import fr.uge.chatdeau.protocol.Neighbor;
import fr.uge.chatdeau.protocol.Peer;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.security.NoSuchAlgorithmException;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

public class PeerReaderTest {

    private static final UGEncrypt.KeyPairRSA KP1;
    private static final UGEncrypt.KeyPairRSA KP2;

    static {
        try {
            KP1 = UGEncrypt.KeyPairRSA.generate();
            KP2 = UGEncrypt.KeyPairRSA.generate();
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    private static ByteBuffer toWriteMode(ByteBuffer readMode) {
        var buf = ByteBuffer.allocate(readMode.remaining());
        buf.put(readMode.duplicate());
        return buf;
    }

    private static ByteBuffer encodePeer(Peer peer) {
        var graph = new java.util.HashMap<UGEncrypt.PublicKeyRSA, Peer>();
        graph.put(peer.publicKey(), peer);
        var frame = PacketWriter.accept(graph);
        var fr = new FrameReader();
        fr.process(toWriteMode(frame));
        var payload = toWriteMode(fr.get().payload);
        payload.flip();       // read mode pour lire
        payload.getShort();   // skip peer_count
        var rest = ByteBuffer.allocate(payload.remaining());
        rest.put(payload);    // copier le reste en write mode
        return rest;
    }

    @Test
    void simpleNoNeighbors() {
        var peer = new Peer(KP1.publicKey(), "127.0.0.1", 8080, List.of());
        var pr = new PeerReader();
        assertEquals(Reader.ProcessStatus.DONE, pr.process(encodePeer(peer)));
        var result = pr.get();
        assertEquals(KP1.publicKey(), result.publicKey());
        assertEquals("127.0.0.1", result.ip());
        assertEquals(8080, result.port());
        assertTrue(result.neighbors().isEmpty());
    }

    @Test
    void withNeighbor() {
        var peer = new Peer(KP1.publicKey(), "192.168.1.1", 9090,
                List.of(new Neighbor(KP2.publicKey())));
        var pr = new PeerReader();
        assertEquals(Reader.ProcessStatus.DONE, pr.process(encodePeer(peer)));
        var result = pr.get();
        assertEquals(1, result.neighbors().size());
        assertEquals(KP2.publicKey(), result.neighbors().get(0).publicKey());
    }

    @Test
    void reset() {
        var peer1 = new Peer(KP1.publicKey(), "10.0.0.1", 1111, List.of());
        var peer2 = new Peer(KP2.publicKey(), "10.0.0.2", 2222, List.of());
        var pr = new PeerReader();
        pr.process(encodePeer(peer1));
        assertEquals("10.0.0.1", pr.get().ip());
        pr.reset();
        pr.process(encodePeer(peer2));
        assertEquals("10.0.0.2", pr.get().ip());
    }

    @Test
    void errorGet() {
        assertThrows(IllegalStateException.class, new PeerReader()::get);
    }
}