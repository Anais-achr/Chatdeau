package fr.uge.chatdeau;

import fr.uge.chatdeau.UGEncrypt.PublicKeyRSA;
import fr.uge.chatdeau.protocol.*;
import fr.uge.chatdeau.reader.*;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.SocketChannel;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.logging.Logger;

public class NodeContext {

    private static final Logger logger = Logger.getLogger(NodeContext.class.getName());
    private static final int BUFFER_SIZE = 65_536;

    private enum HandshakeState {
        WAITING_HELLO,      // coté serveur on attend HELLO
        WAITING_CHALLENGE,  // coté client on a envoyé HELLO et on attend CHALLENGE
        WAITING_RESPONSE,   // coté serveur on a envoyé CHALLENGE et on attend RESPONSE
        WAITING_ACCEPT,     // coté client on a envoyé RESPONSE et on attend ACCEPT
        CONNECTED           // handshake terminé, échange de messages possible
    }

    private final SelectionKey key;
    private final SocketChannel sc;
    private final ChatDeauNode node;
    private final boolean secondHandshake;

    private final ByteBuffer bufferIn = ByteBuffer.allocate(BUFFER_SIZE);
    private  ByteBuffer bufferOut = ByteBuffer.allocate(BUFFER_SIZE);
    private final ArrayDeque<ByteBuffer> queue = new ArrayDeque<>();

    private final FrameReader frameReader = new FrameReader();

    private HandshakeState state;
    private boolean closed = false;
    private PublicKeyRSA peerPublicKey;
    private int peerListeningPort = -1;
    private ByteBuffer pendingNonce = null;
    private boolean closeAfterWrite = false;

    // Connexion entrante coté serveur on attend HELLO
    public NodeContext(SelectionKey key, ChatDeauNode node) {
        this.key = key;
        this.sc = (SocketChannel) key.channel();
        this.node = node;
        this.secondHandshake = false;
        this.peerPublicKey = null;
        this.state = HandshakeState.WAITING_HELLO;
    }

    // Connexion sortante côté client, on a envoyé HELLO et on attend CHALLENGE
    public NodeContext(SelectionKey key, ChatDeauNode node, boolean secondHandshake, PublicKeyRSA peerPublicKey) {
        this.key = key;
        this.sc = (SocketChannel) key.channel();
        this.node = node;
        this.secondHandshake = secondHandshake;
        this.peerPublicKey = peerPublicKey;
        this.state = HandshakeState.WAITING_CHALLENGE;
    }

    // Lecture
    public void doRead() throws IOException {
        if (sc.read(bufferIn) == -1) {
            closed = true;
        }
        processIn();
        updateInterestOps();
    }

    private void processIn() {
        for (; ; ) {
            var status = frameReader.process(bufferIn);
            switch (status) {
                case DONE -> {
                    var frame = frameReader.get();
                    frameReader.reset();
                    dispatch(frame);
                }
                case REFILL -> {
                    return;
                }
                case ERROR -> {
                    silentlyClose();
                    return;
                }
            }
        }
    }

    private void dispatch(Frame frame) {
        try {
            var packet = PacketDecoder.decode(frame);
            switch (packet) {
                case HelloPacket p -> handleHello(p);
                case ChallengePacket p -> handleChallenge(p);
                case ResponsePacket p -> handleResponse(p);
                case AcceptPacket p -> handleAccept(p);
                case RejectPaquet p -> silentlyClose();
                case PeersUpdatePacket p -> handlePeersUpdate(p);
                case MsgOpenPacket p -> handleMsgOpen(p);
                case MsgSecurePacket p -> handleMsgSecure(p);
                case LeaveNetworkAskPacket p -> handleLeaveNetworkAsk(p);
                case LeaveNetworkResponsePacket p -> handleLeaveNetworkResponse(p);
                case LeaveNetworkCancelPacket p -> handleLeaveNetworkCancel(p);
                case LeaveNetworkConfirmPacket p -> handleLeaveNetworkConfirm(p);
                case LeaveNetworkDonePacket p -> handleLeaveNetworkDone(p);
                case RemoveNodePacket p -> handleRemoveNode(p);
            }
        } catch (IllegalStateException e) {
            logger.info("Erreur décodage paquet : " + e.getMessage());
            silentlyClose();
        }
    }

    // Handshake côté serveur
    private void handleHello(HelloPacket p) {

        if (node.getNeighbors().containsKey(p.pubKey())) {
            enqueue(PacketWriter.reject());
            closed = true;
            updateInterestOps();
            return;
        }

        peerPublicKey = p.pubKey();
        peerListeningPort = p.port();
        var nonceBytes = new byte[32];
        new SecureRandom().nextBytes(nonceBytes);
        pendingNonce = ByteBuffer.wrap(nonceBytes);

        try {
            var plain = pendingNonce.duplicate();
            var cipher = ByteBuffer.allocate(UGEncrypt.KEY_SIZE_BYTES);
            peerPublicKey.encrypt(plain, cipher);
            enqueue(PacketWriter.challenge(cipher.flip()));
            state = HandshakeState.WAITING_RESPONSE;
        } catch (Exception e) {
            logger.info("Erreur chiffrement CHALLENGE : " + e.getMessage());
            silentlyClose();
        }
    }

    private void handleResponse(ResponsePacket p) {
        if (pendingNonce == null || !pendingNonce.duplicate().equals(p.nonce().duplicate())) {
            enqueue(PacketWriter.reject());
            closed = true;
            updateInterestOps();
            return;
        }

        try {
            var remote = (InetSocketAddress) sc.getRemoteAddress();
            var remoteIp = remote.getAddress() == null ? "127.0.0.1" : remote.getAddress().getHostAddress();
            if (peerListeningPort > 0) {
                node.registerInboundPeer(peerPublicKey, remoteIp, peerListeningPort);
            }
        } catch (IOException e) {
            logger.info("Impossible de récupérer l'IP du pair: " + e.getMessage());
        }

        node.addNeighbor(peerPublicKey, this);
        node.propagateJoin(node.getGraph().get(node.getPublicKey()), this);
        enqueue(PacketWriter.accept(node.getGraph()));
        state = HandshakeState.CONNECTED;
        node.propagateJoin(node.getGraph().get(peerPublicKey), this);
    }

    // Handshake côté client
    private void handleChallenge(ChallengePacket p) {
        try {
            var cipher = p.cipher().duplicate();
            var plain = ByteBuffer.allocate(UGEncrypt.KEY_SIZE_BYTES);
            node.getKeyPair().privateKey().decrypt(cipher, plain);
            enqueue(PacketWriter.response(plain.flip()));
            state = HandshakeState.WAITING_ACCEPT;
        } catch (Exception e) {
            logger.info("Erreur déchiffrement CHALLENGE : " + e.getMessage());
            silentlyClose();
        }
    }

    private void handleAccept(AcceptPacket p) {
        state = HandshakeState.CONNECTED;
        node.updateGraph(p.peers());

        // si avec connectToNode() peerPublicKey est null alors on le resous depuis le graphe reçu dans ACCEPT
        if (peerPublicKey == null) {
            peerPublicKey = resolvePeerPublicKey();
            if (peerPublicKey == null) {
                silentlyClose();
                return;
            }
        }

        node.addNeighbor(peerPublicKey, this);
        node.propagateJoin(node.getGraph().get(node.getPublicKey()), this);

        if (!secondHandshake && !node.isSecondHandshakeDone()) {
            logger.info("Premier handshake terminé");
            node.connectToSecondPeer();
        } else if (secondHandshake) {
            logger.info("Second handshake terminé");
            node.markSecondHandshakeDone();
        }
    }

    public InetSocketAddress getRemoteAddress() {
        try {
            return (InetSocketAddress) sc.getRemoteAddress();
        } catch (IOException e) {
            return null;
        }
    }

    private PublicKeyRSA resolvePeerPublicKey() {
        try {
            var remoteAddress = (InetSocketAddress) sc.getRemoteAddress();
            var remoteIp = remoteAddress.getAddress().getHostAddress();
            var remotePort = remoteAddress.getPort();
            return node.getGraph().values().stream()
                    .filter(peer -> peer.ip().equals(remoteIp) && peer.port() == remotePort)
                    .map(Peer::publicKey)
                    .findFirst()
                    .orElse(null);
        } catch (IOException e) {
            logger.info("Impossible de récupérer l'adresse distante : " + e.getMessage());
            return null;
        }
    }

    // PEERS_UPDATE
    private void handlePeersUpdate(PeersUpdatePacket packet) {
        if (packet.isJoin()) {
            logger.info("PEERS_UPDATE JOIN reçu");
            var incomingPeer = packet.peer();
            if (incomingPeer == null) {
                logger.info("PEERS_UPDATE JOIN invalide: peer manquant");
                return;
            }

            var changed = node.applyJoinUpdate(incomingPeer);
            if (changed) {
                node.propagateJoin(incomingPeer, this);
                if (!node.isSecondHandshakeDone()) {
                    node.connectToSecondPeer();
                }
            }
            return;
        }

        if (packet.isLeave()) {
            logger.info("PEERS_UPDATE LEAVE");
            return;
        }
    }

    //mgs_open
    private void handleMsgOpen(MsgOpenPacket p) {
        if (!p.currentTarget().equals(node.getPublicKey())) {
            return;
        }

        if (p.isFinalDestination()) {
            System.out.println("[MSG] " + p.message());
            return;
        }

        var next = p.nextHop();
        var nextCtx = node.getNeighbors().get(next.currentTarget());

        if (nextCtx == null) {
            return;
        }

        nextCtx.enqueue(PacketWriter.msgOpen(next.path(), next.currentHop(), next.message()));
    }

    private void handleMsgSecure(MsgSecurePacket p) {
        try {
            var plainBytes = SecureLayer.decryptBlocs(p.blocs(), node.getKeyPair().privateKey());
            var layer = SecureLayer.deserialize(plainBytes);
            for (var instr : layer.instructions()) {
                switch (instr) {
                    case SecureLayer.PassForward pf -> {
                        var nextCtx = node.getNeighbors().get(pf.nextKey());
                        if (nextCtx == null) {
                            logger.info("MSG_SECURE : next_key inconnu, rejet silencieux");
                            return;
                        }
                        nextCtx.enqueue(PacketWriter.msgSecure(pf.payload()));
                    }
                    case SecureLayer.Message m -> {
                        if (!m.content().isEmpty()) {
                            System.out.println("[MSG SECURE] " + m.content());
                        }
                    }
                }
            }
        } catch (Exception e) {
            logger.info("MSG_SECURE : rejet silencieux  " + e.getMessage());
        }
    }

    // BYE
/*    private void handleBye(ByePacket p) {
        node.removeNeighbor(p.pubKey());
        silentlyClose();
    }*/

    private void handleLeaveNetworkAsk(LeaveNetworkAskPacket packet) {
        node.processLeaveNetworkAsk(peerPublicKey, this); // adapte ta signature
    }

    private void handleLeaveNetworkResponse(LeaveNetworkResponsePacket packet) {
        node.processLeaveNetworkResponse(peerPublicKey, packet.accepted()); // ou packet.answer()
    }

    private void handleLeaveNetworkCancel(LeaveNetworkCancelPacket packet) {
        node.processLeaveCancel(peerPublicKey);
    }

    private void handleLeaveNetworkConfirm(LeaveNetworkConfirmPacket packet) {
        node.processLeaveConfirm(peerPublicKey, packet.newConnections());
    }

    private void handleLeaveNetworkDone(LeaveNetworkDonePacket packet) {
        node.processLeaveDone(peerPublicKey);
    }

    private void handleRemoveNode(RemoveNodePacket packet) {
        node.removeAndPropagate(packet.leaverKey(), this);
    }

    public boolean isConnected() {
        return state == HandshakeState.CONNECTED;
    }

    public void closeAfterWrite() {
        this.closeAfterWrite = true;
        updateInterestOps();
    }

    // Écriture
    public void doWrite() throws IOException {
        processOut();
        bufferOut.flip();
        sc.write(bufferOut);
        bufferOut.compact();
        updateInterestOps();
    }

    private void processOut() {
        while (!queue.isEmpty()) {
            var packet = queue.peek();
            while (bufferOut.remaining() < packet.remaining()) {
                var newBuffer = ByteBuffer.allocate(bufferOut.capacity() * 2);
                bufferOut.flip();
                newBuffer.put(bufferOut);
                bufferOut = newBuffer;
            }
            queue.poll();
            bufferOut.put(packet);
        }
    }

    public void enqueue(ByteBuffer packet) {
        queue.add(packet);
        processOut();
        updateInterestOps();
    }

    // InterestOps() et fermeture
    private void updateInterestOps() {
        if (!key.isValid()) {
            return;
        }

        boolean hasDataToWrite = bufferOut.position() != 0 || !queue.isEmpty();

        if (closeAfterWrite) {
            if (hasDataToWrite) {
                key.interestOps(SelectionKey.OP_WRITE);
            } else {
                silentlyClose();
            }
            return;
        }

        int newInterestOps = 0;
        if (!closed && bufferIn.hasRemaining()) {
            newInterestOps |= SelectionKey.OP_READ;
        }
        if (bufferOut.position() != 0) {
            newInterestOps |= SelectionKey.OP_WRITE;
        }
        if (newInterestOps == 0) {
            silentlyClose();
            return;
        }
        key.interestOps(newInterestOps);
    }

    private void silentlyClose() {
        try {
            sc.close();
        } catch (IOException e) {
            // on ignore
        }
    }

    public void startHandshake() {
        enqueue(PacketWriter.hello(node.getPublicKey(), node.getPort()));
    }
}