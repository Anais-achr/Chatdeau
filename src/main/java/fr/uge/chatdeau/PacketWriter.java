package fr.uge.chatdeau;

import fr.uge.chatdeau.UGEncrypt.PublicKeyRSA;
import fr.uge.chatdeau.protocol.PacketType;
import fr.uge.chatdeau.protocol.Peer;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

public class PacketWriter {

    private PacketWriter() {}

    /**
     * Sérialise une PublicKeyRSA via to() et retourne les octets
     */
    private static ByteBuffer encodePublicKey(PublicKeyRSA key) {
        var buf = ByteBuffer.allocate(UGEncrypt.MAX_PUBLIC_KEY_SIZE);
        key.to(buf);
        buf.flip();
        return buf;
    }

    static ByteBuffer buildFrame(PacketType type, ByteBuffer payload) {
        payload.flip();
        int frameLen = 4 + 1 + payload.remaining();
        ByteBuffer frame = ByteBuffer.allocate(frameLen);
        frame.putInt(frameLen);
        frame.put((byte) type.value);
        frame.put(payload);
        frame.flip();
        return frame;
    }

    public static ByteBuffer hello(PublicKeyRSA pubKey, int port) {
        var encoded = encodePublicKey(pubKey);
        var p = ByteBuffer.allocate(Short.BYTES + encoded.remaining() + Integer.BYTES);
        p.putShort((short) encoded.remaining());
        p.put(encoded);
        p.putInt(port);
        return buildFrame(PacketType.HELLO, p);
    }

    public static ByteBuffer challenge(ByteBuffer encryptedNonce) {
        if (encryptedNonce.remaining() != 256)
            throw new IllegalArgumentException("RSA produit toujours 256 octets");
        var p = ByteBuffer.allocate(256);
        p.put(encryptedNonce.duplicate());
        return buildFrame(PacketType.CHALLENGE, p);
    }

    public static ByteBuffer response(ByteBuffer nonce) {
        if (nonce.remaining() != 32)
            throw new IllegalArgumentException("Le nonce doit faire 32 octets");
        var p = ByteBuffer.allocate(32);
        p.put(nonce.duplicate());
        return buildFrame(PacketType.RESPONSE, p);
    }

    public static ByteBuffer reject() {
        return buildFrame(PacketType.REJECT, ByteBuffer.allocate(0));
    }

    /**
     * Sérialise le graphe complet du réseau :
     * [ node_count(2) | peer1 | peer2 | ... ]
     * Chaque peer : [ key_len | pub_key | ip_len | ip | port | neighbor_count | neighbors ]
     */
    public static ByteBuffer accept(Map<PublicKeyRSA, Peer> graph) {
        var peers = graph.values();

        // Calcul de la taille totale avant allocation
        int size = Short.BYTES; // node_count
        for (var peer : peers) {
            size += peerSize(peer);
        }

        var payload = ByteBuffer.allocate(size);
        payload.putShort((short) peers.size()); // node_count

        for (var peer : peers) {
            writePeer(payload, peer);
        }

        return buildFrame(PacketType.ACCEPT, payload);
    }

    public static ByteBuffer peersUpdateJoin(Peer incomingPeer) {
        var payloadSize = 1 + peerSize(incomingPeer);
        var payload = ByteBuffer.allocate(payloadSize);

        payload.put((byte) 0x01);
        writePeer(payload, incomingPeer);

        return buildFrame(PacketType.PEERS_UPDATE, payload);
    }

    /**
     * Calcule la taille en octets d'un peer dans le payload ACCEPT.
     * Format : [ key_len(2) | pub_key | ip_len(2) | ip | port(4) | neighbor_count(2) | neighbors ]
     */
    public static int peerSize(Peer peer) {
        var k  = encodePublicKey(peer.publicKey());
        var ip = peer.ip().getBytes(StandardCharsets.UTF_8);

        int size = Short.BYTES + k.remaining()
                + Short.BYTES + ip.length
                + Integer.BYTES
                + Short.BYTES;

        for (var nb : peer.neighbors()) {
            size += Short.BYTES + encodePublicKey(nb.publicKey()).remaining();
        }
        return size;
    }

    /**
     * Écrit le peer dans le buffer.
     * Le buffer doit avoir suffisamment d'espace qu'on calcule au préalable avec peerSize()
     */
    private static void writePeer(ByteBuffer buf, Peer peer) {
        var k  = encodePublicKey(peer.publicKey());
        var ip = peer.ip().getBytes(StandardCharsets.UTF_8);

        buf.putShort((short) k.remaining());
        buf.put(k);
        buf.putShort((short) ip.length);
        buf.put(ip);
        buf.putInt(peer.port());
        buf.putShort((short) peer.neighbors().size());

        for (var nb : peer.neighbors()) {
            var nk = encodePublicKey(nb.publicKey());
            buf.putShort((short) nk.remaining());
            buf.put(nk);
        }
    }
    /**
     * Format : [ path_len(2) | path[] | current_hop(2) | payload_len(4) | payload(UTF-8) ]
     * Chaque entrée de path[] : [ key_len(2) | pub_key ]
     */
    public static ByteBuffer msgOpen(List<PublicKeyRSA> path, int currentHop, String message) {
        var msgBytes = message.getBytes(StandardCharsets.UTF_8);

        int size = Short.BYTES;
        for (var key : path) {
            size += Short.BYTES + encodePublicKey(key).remaining();
        }
        size += Short.BYTES + Integer.BYTES + msgBytes.length;

        var p = ByteBuffer.allocate(size);
        p.putShort((short) path.size());
        for (var key : path) {
            var k = encodePublicKey(key);
            p.putShort((short) k.remaining());
            p.put(k);
        }
        p.putShort((short) currentHop);
        p.putInt(msgBytes.length);
        p.put(msgBytes);
        return buildFrame(PacketType.MSG_OPEN, p);
    }

    public static ByteBuffer leaveNetworkAsk() {
        return buildFrame(PacketType.LEAVE_NETWORK_ASK, ByteBuffer.allocate(0));
    }

    public static ByteBuffer leaveNetworkResponse(boolean accepted) {
        var payload = ByteBuffer.allocate(1);
        payload.put((byte) (accepted ? 1 : 0));
        return buildFrame(PacketType.LEAVE_NETWORK_RESPONSE, payload);
    }

    public static ByteBuffer leaveNetworkCancel() {
        return buildFrame(PacketType.LEAVE_NETWORK_CANCEL, ByteBuffer.allocate(0));
    }

    public static ByteBuffer leaveNetworkConfirm(List<Peer> newConnections) {
        var size = Short.BYTES;

        for (var peer : newConnections) {
            size += peerSize(peer);
        }
        var payload = ByteBuffer.allocate(size);
        payload.putShort((short) newConnections.size());

        for (var peer : newConnections) {
            writePeer(payload, peer);
        }

        return buildFrame(PacketType.LEAVE_NETWORK_CONFIRM, payload);
    }

    public static ByteBuffer leaveNetworkDone() {
        return buildFrame(PacketType.LEAVE_NETWORK_DONE, ByteBuffer.allocate(0));
    }

    public static ByteBuffer removeNode(PublicKeyRSA leaverKey) {
        var encoded = encodePublicKey(leaverKey);
        var payload = ByteBuffer.allocate(Short.BYTES + encoded.remaining());
        payload.putShort((short) encoded.remaining());
        payload.put(encoded);
        return buildFrame(PacketType.REMOVE_NODE, payload);
    }


    /**
     * Format : [ frame_len(4) | type=0x11(1) | nb_blocs(2) | blocs[] ]
     * blocs.length DOIT être un multiple de 256
     */
    public static ByteBuffer msgSecure(ByteBuffer blocs) {
        if (blocs.remaining() % UGEncrypt.KEY_SIZE_BYTES != 0) {
            throw new IllegalArgumentException("blocs.remaining() doit être un multiple de 256");
        }
        int nbBlocs = blocs.remaining() / UGEncrypt.KEY_SIZE_BYTES;
        var p = ByteBuffer.allocate(Short.BYTES + blocs.remaining());
        p.putShort((short) nbBlocs);
        p.put(blocs.duplicate());
        return buildFrame(PacketType.MSG_SECURE, p);
    }
}