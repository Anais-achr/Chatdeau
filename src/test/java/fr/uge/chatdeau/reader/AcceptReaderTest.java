package fr.uge.chatdeau.reader;

import fr.uge.chatdeau.UGEncrypt;
import fr.uge.chatdeau.PacketWriter;
import fr.uge.chatdeau.protocol.Neighbor;
import fr.uge.chatdeau.protocol.Peer;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

public class AcceptReaderTest {

    private static final UGEncrypt.KeyPairRSA KP1;
    private static final UGEncrypt.KeyPairRSA KP2;
    private static final UGEncrypt.KeyPairRSA KP3;

    static {
        try {
            KP1 = UGEncrypt.KeyPairRSA.generate();
            KP2 = UGEncrypt.KeyPairRSA.generate();
            KP3 = UGEncrypt.KeyPairRSA.generate();
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    private static ByteBuffer toWriteMode(ByteBuffer readMode) {
        var buf = ByteBuffer.allocate(readMode.remaining());
        buf.put(readMode.duplicate());
        return buf;
    }

    private static ByteBuffer encodeAccept(List<Peer> peers) {
        var graph = new HashMap<UGEncrypt.PublicKeyRSA, Peer>();
        for (var p : peers) graph.put(p.publicKey(), p);
        var frame = PacketWriter.accept(graph);
        var fr = new FrameReader();
        fr.process(toWriteMode(frame));
        return toWriteMode(fr.get().payload);
    }

    @Test
    void empty() {
        var bb = encodeAccept(List.of());
        var ar = new AcceptReader();
        assertEquals(Reader.ProcessStatus.DONE, ar.process(bb));
        assertTrue(ar.get().peers().isEmpty());
    }

    @Test
    void singlePeer() {
        var peer = new Peer(KP1.publicKey(), "127.0.0.1", 8080, List.of());
        var ar = new AcceptReader();
        assertEquals(Reader.ProcessStatus.DONE, ar.process(encodeAccept(List.of(peer))));
        assertEquals(1, ar.get().peers().size());
        assertEquals(KP1.publicKey(), ar.get().peers().get(0).publicKey());
    }

    @Test
    void twoPeers() {
        var p1 = new Peer(KP1.publicKey(), "10.0.0.1", 1111, List.of());
        var p2 = new Peer(KP2.publicKey(), "10.0.0.2", 2222,
                List.of(new Neighbor(KP3.publicKey())));
        var ar = new AcceptReader();
        assertEquals(Reader.ProcessStatus.DONE, ar.process(encodeAccept(List.of(p1, p2))));
        assertEquals(2, ar.get().peers().size());
    }

    @Test
    void reset() {
        var p1 = new Peer(KP1.publicKey(), "1.1.1.1", 1, List.of());
        var p2 = new Peer(KP2.publicKey(), "2.2.2.2", 2, List.of());
        var ar = new AcceptReader();
        ar.process(encodeAccept(List.of(p1)));
        assertEquals(1, ar.get().peers().size());
        ar.reset();
        ar.process(encodeAccept(List.of(p1, p2)));
        assertEquals(2, ar.get().peers().size());
    }

    @Test
    void errorGet() {
        assertThrows(IllegalStateException.class, new AcceptReader()::get);
    }
}