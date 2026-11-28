package fr.uge.chatdeau;

import fr.uge.chatdeau.UGEncrypt.PublicKeyRSA;
import fr.uge.chatdeau.protocol.Peer;
import fr.uge.chatdeau.UGEncrypt.KeyPairRSA;
import fr.uge.chatdeau.protocol.SecureLayer;


import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.*;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.logging.Logger;

public class ChatDeauNode {

    private static final Logger logger = Logger.getLogger(ChatDeauNode.class.getName());

    private final Graph graph;
    private final ServerSocketChannel serverChannel;
    private final Selector selector;
    private final KeyPairRSA keyPair;
    private final String ip;
    private final int port;



    // Indique si on a déjà initié le second handshake
    private boolean secondHandshakeDone = false;

    private final CommandHandler commandHandler;

    private final Thread console;

    //leave
    private boolean leaveInProgress = false;
    private boolean neighborLeaveInProgress = false;

    private int expectedResponses = 0;
    private int receivedPositiveResponses = 0;

    private int expectedDone = 0;
    private int receivedDone = 0;

    private boolean leftNetwork = false;

    public ChatDeauNode(Graph graph, KeyPairRSA keyPair, int port, String ip) throws IOException, NoSuchAlgorithmException {
        this.graph = graph;
        this.ip = ip;
        this.port = port;
        this.keyPair = keyPair;
        this.serverChannel = ServerSocketChannel.open();
        this.serverChannel.bind(new InetSocketAddress(port));
        this.selector = Selector.open();
        this.commandHandler = new CommandHandler(selector);
        this.console = Thread.ofPlatform().unstarted(this::consoleRun);
    }

    // boucle principale
    public void launch() throws IOException {
        serverChannel.configureBlocking(false);
        serverChannel.register(selector, SelectionKey.OP_ACCEPT);

        // S'enregistrer soi-même dans le graphe
        //graph.put(getPublicKey(), new Peer(getPublicKey(), ip, port, List.of()));
        graph.updateSelfInGraph();

        console.start();

        while (!Thread.interrupted()) {
            try {
                selector.select(this::treatKey);
            } catch (UncheckedIOException tunneled) {
                throw tunneled.getCause();
            }
            processCommands();

            if (leftNetwork && allConnectionsClosed()) {
                break;
            }
        }

        selector.close();
        serverChannel.close();
        System.exit(0);
    }

    public void requestLeaveNetwork() {
        logger.info("[LEAVE] Start leave request");

        if (leaveInProgress || neighborLeaveInProgress) return;

        leaveInProgress = true;
        expectedResponses = graph.getNeighbors().size();
        receivedPositiveResponses = 0;
        expectedDone = 0;
        receivedDone = 0;

        //si y'a pas de voisin on supprime direct
        if (expectedResponses == 0) {
            graph.removeNodeFromGraph(getPublicKey());
            leaveInProgress = false;
            return;
        }

        //sinon on envoi un ASK a tous les voisins directe
        var ask = PacketWriter.leaveNetworkAsk();
        for(var voisin: graph.getNeighbors().entrySet()) {
            voisin.getValue().enqueue(ask.duplicate());
        }
        logger.info("[LEAVE] ASK sent to " + expectedResponses + " direct neighbors");
    }

    public void processLeaveNetworkAsk(PublicKeyRSA requesterKey, NodeContext nodeContext) {
        var accepted = false;

        //si on aide deja un voisin (on attend un paquet confir ou cancel)
        if (neighborLeaveInProgress) {
            accepted = false;
        }
        //si on veut partir nous aussi
        else if(leaveInProgress) {
            var gagnant = comparePublicKeyOrder(getPublicKey(), requesterKey);

            if(gagnant >= 0) {
                accepted = true;
                leaveInProgress = false;
                expectedResponses = 0;
                receivedPositiveResponses = 0;
                expectedDone = 0;
                receivedDone = 0;
            }
        } else {
            accepted = true;
        }

        if (accepted) {
            neighborLeaveInProgress = true;
        }

        nodeContext.enqueue(PacketWriter.leaveNetworkResponse(accepted));
        logger.info("[LEAVE] ASK received from neighbor -> answer=" + (accepted ? 1 : 0));

    }

    private int comparePublicKeyOrder(PublicKeyRSA publicKey, PublicKeyRSA requesterKey) {
        return Integer.compare(publicKey.hashCode(), requesterKey.hashCode());
    }

    public void processLeaveNetworkResponse(PublicKeyRSA fromKey, boolean accepted) {

        logger.info("[LEAVE] RESPONSE received: " + (accepted ? 1 : 0));

        if (!leaveInProgress) {
            return;
        }

        if (!accepted) {
            logger.info("[LEAVE] At least one negative response -> CANCEL");
            negativeResponse();
            return;
        }

        positiveResponse();
    }

    private void negativeResponse() {
        //cancel aux voisins
        var cancel = PacketWriter.leaveNetworkCancel();
        for (var voisin : graph.getNeighbors().entrySet()) {
            voisin.getValue().enqueue(cancel.duplicate());
        }

        leaveInProgress = false;
        expectedResponses = 0;
        receivedPositiveResponses = 0;
        expectedDone = 0;
        receivedDone = 0;
    }

    private void positiveResponse() {
        receivedPositiveResponses++;
        logger.info("[LEAVE] Positive responses: " + receivedPositiveResponses + "/" + expectedResponses);

        //quand on a pas necore otout recu on attend
        if (receivedPositiveResponses < expectedResponses) return;

        expectedDone = graph.getNeighbors().size();
        receivedDone = 0;


        for (var voisin : graph.getNeighbors().entrySet()) {
            var key = voisin.getKey();
            var context = voisin.getValue();

            var connectionsToCreate = new ArrayList<Peer>();
            for (var elem : graph.getNeighbors().keySet()) {
                if (elem.equals(key)) {
                    continue;
                }
                var p = graph.getGraph().get(elem);
                if (p != null) {
                    connectionsToCreate.add(p);
                }
            }
            context.enqueue(PacketWriter.leaveNetworkConfirm(connectionsToCreate));
            logger.info("[LEAVE] All accepted -> CONFIRM sent to neighbors");
        }
    }

    public void processLeaveCancel(PublicKeyRSA peerPublicKey) {
        neighborLeaveInProgress = false;
    }

    public void processLeaveConfirm(PublicKeyRSA fromKey, List<Peer> newConnections) {

        logger.info("[LEAVE] CONFIRM received with " + newConnections.size() + " new connections");

        for (var peer : newConnections) {
            //si c'est lui meme
            if (peer.publicKey().equals(getPublicKey())) {
                continue;
            }
            //si il est deja connecté
            if (getNeighbors().containsKey(peer.publicKey())) {
                continue;
            }

            try {
                connectToPeer(peer, false);
            } catch (IOException e) {
                logger.info("echec connexion demandee vers " + peer.ip() + ":" + peer.port());
            }
        }
        var context = graph.getNeighbors().get(fromKey);
        if (context != null) {
            context.enqueue(PacketWriter.leaveNetworkDone());
            logger.info("[LEAVE] DONE sent to leaver");
        }
    }


    public void processLeaveDone(PublicKeyRSA peerPublicKey) {
        if (!leaveInProgress) return;

        logger.info("[LEAVE] DONE received: " + receivedDone + "/" + expectedDone);

        //on att de recevoir un done de tous les voisins directs
        if (++receivedDone < expectedDone){
            return;
        }
        finishLeave();
    }

    private void finishLeave() {
        logger.info("[LEAVE] All DONE received -> broadcasting REMOVE_NODE");

        var remove = PacketWriter.removeNode(getPublicKey());
        for (var contexte : graph.getNeighbors().values()) {
            contexte.enqueue(remove.duplicate());
            contexte.closeAfterWrite();
        }

        graph.removeNodeFromGraph(getPublicKey());
        graph.clearNeighbors();

        leaveInProgress = false;
        neighborLeaveInProgress = false;
        expectedResponses = 0;
        receivedPositiveResponses = 0;
        expectedDone = 0;
        receivedDone = 0;

        logger.info("[LEAVE] Local leave finished");
        leftNetwork = true;
    }


    static private class CommandHandler {
        private final Object lock = new Object();
        private final ArrayDeque<String> commands = new ArrayDeque<>();
        private final Selector selector;

        public CommandHandler(Selector selector) {
            this.selector = selector;
        }

        public List<String> retrieveCommands() {
            synchronized (lock) {
                var commandsList = commands.stream().toList();
                commands.clear();
                return commandsList;
            }
        }

        public void sendCommand(String command) {
            synchronized (lock) {
                commands.addLast(command);
                selector.wakeup();
            }
        }
    }

    private void consoleRun() {
        try (var scanner = new Scanner(System.in)) {
            while (scanner.hasNextLine()) {
                var line = scanner.nextLine().trim();
                commandHandler.sendCommand(line);
            }
        } catch (IllegalStateException e) {
            throw new AssertionError(e);
        } finally {
            logger.info("Console thread stopping");
        }
    }

    private void processCommands() {
        for (var command : commandHandler.retrieveCommands()) {
            if (command.equals("list")) {
                listNodes();
            } else if (command.startsWith("sendsecure ")) {
                var parts = command.split(" ", 3);
                if (parts.length < 3) {
                    System.out.println("Usage : sendsecure <index> <message>");
                    continue;
                }
                try {
                    sendMessageSecure(Integer.parseInt(parts[1]), parts[2]);
                } catch (NumberFormatException e) {
                    System.out.println("Index invalide");
                }
            } else if (command.startsWith("send ")) {
                var parts = command.split(" ", 3);
                if (parts.length < 3) {
                    System.out.println("Usage : send <index> <message>");
                    continue;
                }
                try {
                    sendMessageOpen(Integer.parseInt(parts[1]), parts[2]);
                } catch (NumberFormatException e) {
                    System.out.println("Index invalide");
                }
            } else if (command.equals("leave")) {
                logger.info("[CMD] leave");
                requestLeaveNetwork();
            } else {
                System.out.println("Commandes : list | send <index> <message> | sendsecure <index> <message>");
            }
        }
    }

    private void listNodes() {
        var peers = graph.sortedPeers();
        if (peers.isEmpty()) {
            System.out.println("Aucun autre nœud connu");
            return;
        }

        for (int i = 0; i < peers.size(); i++) {
            var peer = peers.get(i);
            System.out.println("[" + i + "] " + peer.ip() + ":" + peer.port());
        }
    }



    private void sendMessageOpen(int index, String message) {
        var peers = graph.sortedPeers();
        if (index < 0 || index >= peers.size()) {
            System.out.println("Index invalide");
            return;
        }
        var destination = peers.get(index).publicKey();

        // Voisin direct donc pas besoin de BFS
        if (graph.getNeighbors().containsKey(destination)) {
            graph.getNeighbors().get(destination).enqueue(PacketWriter.msgOpen(List.of(getPublicKey(), destination), 1, message));
            System.out.println("Message envoyé");
            return;
        }

        // Sinon BFS
        var path = graph.bfs(getPublicKey(), destination);
        if (path.size() < 2) {
            System.out.println("Aucun chemin vers ce nœud");
            return;
        }
        var firstHop = graph.getNeighbors().get(path.get(1));
        if (firstHop == null) {
            System.out.println("Premier voisin introuvable");
            return;
        }
        firstHop.enqueue(PacketWriter.msgOpen(path, 1, message));
        System.out.println("Message envoyé");
    }

    private void sendMessageSecure(int index, String message) {
        var peers = graph.sortedPeers();
        if (index < 0 || index >= peers.size()) {
            System.out.println("Index invalide");
            return;
        }
        var destination = peers.get(index).publicKey();

        var adjacency = graph.getAdjacencyMap();

        // chemin aller aléatoire de A vers D
        var forwardPath = RandomWalkRouter.findPath(adjacency, getPublicKey(), destination);

        if (forwardPath.size() < 2) {
            System.out.println("Chemin aller introuvable");
            return;
        }

        var returnPath = RandomWalkRouter.findPath(adjacency, destination, getPublicKey());

        if (returnPath.size() < 2) {
            System.out.println("Chemin retour introuvable");
            return;
        }

        var forwardWithoutSrc = forwardPath.subList(1, forwardPath.size());
        var returnWithoutDst  = returnPath.subList(1, returnPath.size());

        try {
            ByteBuffer onion = SecureLayer.buildOnion(forwardWithoutSrc, returnWithoutDst, message);
            var firstHop = graph.getNeighbors().get(forwardWithoutSrc.getFirst());
            firstHop.enqueue(PacketWriter.msgSecure(onion));
            System.out.println("Message sécurisé envoyé");
        } catch (Exception e) {
            System.out.println("Erreur construction message sécurisé : " + e.getMessage());
        }
    }

    private void treatKey(SelectionKey key) {
        try {
            if (key.isValid() && key.isAcceptable()) {
                doAccept(key);
            }
            if (key.isValid() && key.isConnectable()) {
                doConnect(key);
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        try {
            if (key.isValid() && key.isReadable()) {
                ((NodeContext) key.attachment()).doRead();
            }
            if (key.isValid() && key.isWritable()) {
                ((NodeContext) key.attachment()).doWrite();
            }
        } catch (IOException e) {
            logger.info("Connexion fermée : " + e.getMessage());
            silentlyClose(key);
        }
    }

    // Connexions entrantes
    private void doAccept(SelectionKey key) throws IOException {
        var sc = serverChannel.accept();
        if (sc == null) {
            return;
        }
        sc.configureBlocking(false);
        var clientKey = sc.register(selector, SelectionKey.OP_READ);
        clientKey.attach(new NodeContext(clientKey, this));
        logger.info("Connexion entrante acceptée");
    }

    // Connexions sortantes
    /**
     * Ouvre une connexion TCP vers ip:port
     * Le handshake HELLO sera envoyé dans doConnect() quand la connexion est établie
     */

    // premiere connexion pour établir le contact
    public void connectToNode(String ip, int targetPort) throws IOException {
        var sc = SocketChannel.open();
        sc.configureBlocking(false);
        sc.connect(new InetSocketAddress(ip, targetPort));
        var key = sc.register(selector, SelectionKey.OP_CONNECT);
        key.attach(new NodeContext(key, this, false, null));
    }

    // Connexion vers un peer connu du graphe
    public void connectToPeer(Peer peer, boolean secondHandshake) throws IOException {
        var sc = SocketChannel.open();
        sc.configureBlocking(false);
        sc.connect(new InetSocketAddress(peer.ip(), peer.port()));
        var key = sc.register(selector, SelectionKey.OP_CONNECT);
        key.attach(new NodeContext(key, this, secondHandshake, peer.publicKey()));
    }


    /**
     * Fin de la connexion TCP non-bloquante
     * On envoie HELLO pour démarrer le handshake
     */
    private void doConnect(SelectionKey key) throws IOException {
        var sc = (SocketChannel) key.channel();
        try {
            if (!sc.finishConnect()) {
                return;
            }
            key.interestOps(SelectionKey.OP_READ);
            logger.info("Connexion TCP établie avec " + sc.getRemoteAddress());
            ((NodeContext) key.attachment()).startHandshake();
        } catch (IOException e) {
            logger.info("Échec connexion TCP : " + e.getMessage());
            silentlyClose(key);
        }
    }

    // Second handshake
    /**
     * Après réception de ACCEPT, choisit aléatoirement un nœud B
     * dans le graphe (distinct du nœud A déjà connecté) et initie
     * un second handshake complet
     */
    public void connectToSecondPeer() {
        if (secondHandshakeDone) {
            return;
        }

        var connectedAddresses = graph.getNeighbors().values().stream()
                .map(NodeContext::getRemoteAddress)
                .filter(Objects::nonNull)
                .toList();

        var candidates = graph.getGraph().values().stream()
                .filter(p -> !p.publicKey().equals(getPublicKey()))
                .filter(p -> connectedAddresses.stream().noneMatch(addr ->
                        addr.getHostString().equals(p.ip())
                                && addr.getPort() == p.port()
                ))
                .toList();

        var shuffled = new ArrayList<>(candidates);
        Collections.shuffle(shuffled);

        for (var candidate : shuffled) {
            try {
                logger.info("Tentative connexion vers " + candidate.ip() + ":" + candidate.port());
                connectToPeer(candidate, true);
                return;
            } catch (IOException e) {
                logger.info("Impossible d'initier la connexion vers " + candidate.ip() + ":" + candidate.port() + " : " + e.getMessage());
            }
        }

        logger.info("Aucun second nœud joignable on attendra un PEERS_UPDATE");
    }

    public void markSecondHandshakeDone() {
        secondHandshakeDone = true;
    }

    public boolean isSecondHandshakeDone() {
        return secondHandshakeDone;
    }

    public KeyPairRSA getKeyPair() { return keyPair; }
    public PublicKeyRSA getPublicKey() { return keyPair.publicKey(); }
    public int getPort() { return port; }
    public Map<PublicKeyRSA, NodeContext> getNeighbors() { return graph.getNeighbors(); }
    public Map<PublicKeyRSA, Peer> getGraph() { return graph.getGraph(); }
    public void registerInboundPeer(PublicKeyRSA pubKey, String ip, int port) { graph.registerInboundPeer(pubKey, ip, port); }
    public void addNeighbor(PublicKeyRSA pubKey, NodeContext ctx) { graph.addNeighbor(pubKey, ctx); }
    public void propagateJoin(Peer peer, NodeContext sender) { graph.propagateJoin(peer, sender); }
    public void updateGraph(List<Peer> peers) { graph.updateGraph(peers); }
    public boolean applyJoinUpdate(Peer peer) { return graph.applyJoinUpdate(peer); }
    public void removeNodeFromGraph(PublicKeyRSA key) { graph.removeNodeFromGraph(key); }


    // Fermeture
    private void silentlyClose(SelectionKey key) {
        try {
            key.channel().close();
        } catch (IOException e) {
            // on ignore
        }
    }

    public void removeAndPropagate(PublicKeyRSA leaverKey, NodeContext sender) {
        graph.handleRemoveNode(leaverKey, sender);
    }

    private boolean allConnectionsClosed() {
        for (var key : selector.keys()) {
            var channel = key.channel();
            if (channel == serverChannel) continue;
            if (channel.isOpen()) return false;
        }
        return true;
    }


    // Point d'entrée
    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.out.println("Usage : ChatDeauNode <port> [<ip> <port_cible>]");
            return;
        }

        var keyPair = KeyPairRSA.generate();
        var graph = new Graph(keyPair.publicKey(), args[1], Integer.parseInt(args[0]));
        var node = new ChatDeauNode(graph, keyPair, Integer.parseInt(args[0]), args[1]);

        if (args.length == 4) {
            node.connectToNode(args[2], Integer.parseInt(args[3]));
        }
        node.launch();
    }
}