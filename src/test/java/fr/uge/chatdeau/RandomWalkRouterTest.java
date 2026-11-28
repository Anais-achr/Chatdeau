package fr.uge.chatdeau;

import fr.uge.chatdeau.UGEncrypt.PublicKeyRSA;
import org.junit.jupiter.api.Test;

import java.security.NoSuchAlgorithmException;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

public class RandomWalkRouterTest {

    private static PublicKeyRSA key() {
        try {
            return UGEncrypt.KeyPairRSA.generate().publicKey();
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    private static Map<PublicKeyRSA, List<PublicKeyRSA>> fullyConnected(List<PublicKeyRSA> nodes) {
        var graph = new HashMap<PublicKeyRSA, List<PublicKeyRSA>>();
        for (var node : nodes) {
            graph.put(node, nodes.stream().filter(n -> !n.equals(node)).toList());
        }
        return graph;
    }

    @Test
    void pathStartsAtSource() throws Exception {
        var nodes = List.of(key(), key(), key(), key(), key());
        var graph = fullyConnected(nodes);
        var src = nodes.get(0);
        var dst = nodes.get(4);
        var path = RandomWalkRouter.findPath(graph, src, dst);
        assertEquals(src, path.get(0));
    }

    @Test
    void pathEndsAtDest() throws Exception {
        var nodes = List.of(key(), key(), key(), key(), key());
        var graph = fullyConnected(nodes);
        var src = nodes.get(0);
        var dst = nodes.get(4);
        var path = RandomWalkRouter.findPath(graph, src, dst);
        assertEquals(dst, path.get(path.size() - 1));
    }

    @Test
    void pathLengthAtLeastMinLength() throws Exception {
        var nodes = List.of(key(), key(), key(), key(), key());
        var graph = fullyConnected(nodes);
        var src = nodes.get(0);
        var dst = nodes.get(4);
        for (int i = 0; i < 10; i++) {
            var path = RandomWalkRouter.findPath(graph, src, dst);
            assertTrue(path.size() >= 5, "Chemin trop court : " + path.size()); // MIN_LENGTH = 5 en test
        }
    }

    @Test
    void pathContainsLoops() throws Exception {
        var nodes = List.of(key(), key(), key(), key(), key());
        var graph = fullyConnected(nodes);
        var src = nodes.get(0);
        var dst = nodes.get(4);
        boolean foundLoop = false;
        for (int attempt = 0; attempt < 20; attempt++) {
            var path = RandomWalkRouter.findPath(graph, src, dst);
            var seen = new HashSet<PublicKeyRSA>();
            for (var node : path) {
                if (!seen.add(node)) {
                    foundLoop = true;
                    break;
                }
            }
            if (foundLoop) break;
        }
        assertTrue(foundLoop, "Aucune boucle trouvée en 20 tentatives");
    }

    @Test
    void twoPathsAreDifferent() throws Exception {
        var nodes = List.of(key(), key(), key(), key(), key());
        var graph = fullyConnected(nodes);
        var src = nodes.get(0);
        var dst = nodes.get(4);
        var paths = new HashSet<String>();
        for (int i = 0; i < 20; i++) {
            paths.add(RandomWalkRouter.findPath(graph, src, dst).toString());
        }
        assertTrue(paths.size() > 1, "Tous les chemins sont identiques — algo pas aléatoire");
    }
}