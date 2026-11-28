package fr.uge.chatdeau;

import fr.uge.chatdeau.UGEncrypt.PublicKeyRSA;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;

public class RandomWalkRouter {

    private static final Random RANDOM = new Random();
    private static final int MIN_LENGTH = 5;

    private RandomWalkRouter() {}

    public static List<PublicKeyRSA> findPath(
            Map<PublicKeyRSA, List<PublicKeyRSA>> graph,
            PublicKeyRSA source,
            PublicKeyRSA dest) {

        int n = graph.size();
        int maxSteps = Math.max(n * n, MIN_LENGTH * 3);

        while (true) {
            var result = walk(graph, source, dest, maxSteps);
            if (result != null) return result;
        }
    }

    private static List<PublicKeyRSA> walk(
            Map<PublicKeyRSA, List<PublicKeyRSA>> graph,
            PublicKeyRSA source,
            PublicKeyRSA dest,
            int maxSteps) {

        var path = new ArrayList<PublicKeyRSA>();
        path.add(source);
        var current = source;

        for (int steps = 0; steps < maxSteps; steps++) {
            var neighbors = graph.get(current);
            if (neighbors == null || neighbors.isEmpty()) return null;

            current = neighbors.get(RANDOM.nextInt(neighbors.size()));
            path.add(current);

            if (current.equals(dest) && path.size() >= MIN_LENGTH) {
                return path;
            }
        }
        return null;
    }
}