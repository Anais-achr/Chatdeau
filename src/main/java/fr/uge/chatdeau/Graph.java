package fr.uge.chatdeau;

import fr.uge.chatdeau.UGEncrypt.PublicKeyRSA;
import fr.uge.chatdeau.protocol.Neighbor;
import fr.uge.chatdeau.protocol.Peer;

import java.util.*;
import java.util.logging.Logger;

public class Graph {

    private final PublicKeyRSA selfKey;
    private final String selfIp;
    private final int selfPort;

    private static final Logger logger = Logger.getLogger(Graph.class.getName());

    // Graphe global : clé publique + peer qui contient (adresse ip + port + liste de voisins)
    private final Map<PublicKeyRSA, Peer> graph = new HashMap<>();

    // Table de voisinage : chaque voisin est rattaché a un contxte
    private final Map<PublicKeyRSA, NodeContext> neighbors = new HashMap<>();

    public Graph(PublicKeyRSA selfKey, String selfIp, int selfPort) {
        this.selfKey = Objects.requireNonNull(selfKey);
        this.selfIp = Objects.requireNonNull(selfIp);
        this.selfPort = selfPort;
    }

    public Map<PublicKeyRSA, Peer> getGraph() {
        return Collections.unmodifiableMap(graph);
    }

    public Map<PublicKeyRSA, NodeContext> getNeighbors() {
        return Collections.unmodifiableMap(neighbors);
    }

    public List<Peer> sortedPeers() {
        return graph.values().stream()
                .filter(p -> !p.publicKey().equals(selfKey))
                .sorted(Comparator.comparing(Peer::ip).thenComparingInt(Peer::port))
                .toList();
    }

    // méthodes pour à mettre à jour graphe
    public void updateGraph(List<Peer> peers) {
        for (var peer : peers) {
            graph.put(peer.publicKey(), peer);
        }
    }

    public boolean applyJoinUpdate(Peer incomingPeer) {
        Objects.requireNonNull(incomingPeer);

        var existing = graph.get(incomingPeer.publicKey());

        // nœud inconnu donc on ajoute et on propage
        if (existing == null) {
            graph.put(incomingPeer.publicKey(), incomingPeer);
            return true;
        }

        // si nœud déjà connu  on met à jour le graphe local mais sans propager
        graph.put(incomingPeer.publicKey(), incomingPeer);
        return false;
    }

    public void registerInboundPeer(PublicKeyRSA pubKey, String ip, int port) {
        var neighborsList = List.of(new Neighbor(selfKey));
        graph.put(pubKey, new Peer(pubKey, ip, port, neighborsList));
    }

    public void updateSelfInGraph() {
        var myNeighbors = neighbors.keySet().stream()
                .filter(Objects::nonNull)
                .map(Neighbor::new)
                .toList();

        graph.put(selfKey, new Peer(selfKey, selfIp, selfPort, myNeighbors));
    }

    public boolean removeNodeFromGraph(PublicKeyRSA leaverKey) {
        if (!graph.containsKey(leaverKey)) return false;

        graph.remove(leaverKey);
        neighbors.remove(leaverKey);
        for (var entry : graph.entrySet()) {
            var peer = entry.getValue();
            var updated = peer.neighbors().stream()
                    .filter(n -> !n.publicKey().equals(leaverKey))
                    .toList();
            entry.setValue(new Peer(peer.publicKey(), peer.ip(), peer.port(), updated));
        }
        return true;
    }

    public void addNeighbor(PublicKeyRSA pubKey, NodeContext ctx) {
        if (pubKey == null) {
            logger.info("addNeighbor ignoré : clé publique null");
            return;
        }
        neighbors.put(pubKey, ctx);
        updateSelfInGraph();
        logger.info("Nouveau voisin enregistré");
    }

    public void propagateJoin(Peer incomingPeer, NodeContext senderNodeContext) {
        Objects.requireNonNull(incomingPeer);

        var packetTemplate = PacketWriter.peersUpdateJoin(incomingPeer);

        for(var neighbor: neighbors.entrySet()) {
            var neighborContext = neighbor.getValue();
            if(neighborContext == senderNodeContext) {
                continue;
            }
            if (!neighborContext.isConnected()) continue;
            neighborContext.enqueue(packetTemplate.duplicate());
        }
    }

    public void propagateLeave(PublicKeyRSA leaverKey, NodeContext sender) {
        var packet = PacketWriter.removeNode(leaverKey);
        for (var ctx : neighbors.values()) {
            if (ctx == sender) continue;
            if (!ctx.isConnected()) continue;
            ctx.enqueue(packet.duplicate());
        }
    }

    public void handleRemoveNode(PublicKeyRSA leaverKey, NodeContext sender) {
        if (removeNodeFromGraph(leaverKey)) {
            propagateLeave(leaverKey, sender);
        }
    }

    public List<PublicKeyRSA> bfs(PublicKeyRSA src, PublicKeyRSA dst) {
        Objects.requireNonNull(src);
        Objects.requireNonNull(dst);

        if (src.equals(dst)) {
            return List.of(src);
        }

        var queue = new ArrayDeque<PublicKeyRSA>();
        var visited = new HashSet<PublicKeyRSA>();
        var parent = new HashMap<PublicKeyRSA, PublicKeyRSA>();

        queue.add(src);
        visited.add(src);

        while (!queue.isEmpty()) {

            var current = queue.poll();

            var peer = graph.get(current);

            if (peer == null) {
                continue;
            }

            var nextKeys = peer.neighbors().stream()
                    .map(Neighbor::publicKey)
                    .filter(Objects::nonNull)
                    .toList();

            for (var next : nextKeys) {

                if (!visited.add(next)) {
                    continue;
                }

                parent.put(next, current);

                if (next.equals(dst)) {
                    var path = new ArrayList<PublicKeyRSA>();

                    for (var at = dst; at != null; at = parent.get(at)) {
                        path.add(at);
                        if (at.equals(src)) {
                            break;
                        }
                    }

                    Collections.reverse(path);
                    return path;
                }
                queue.add(next);
            }
        }

        return List.of();
    }

    public void clearNeighbors() {
        neighbors.clear();
    }

    public Map<PublicKeyRSA, List<PublicKeyRSA>> getAdjacencyMap() {
        var map = new HashMap<PublicKeyRSA, List<PublicKeyRSA>>();
        for (var entry : graph.entrySet()) {
            var neighbors = entry.getValue().neighbors().stream()
                    .map(Neighbor::publicKey)
                    .filter(Objects::nonNull)
                    .toList();
            map.put(entry.getKey(), neighbors);
        }
        return map;
    }
}
