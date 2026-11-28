package fr.uge.chatdeau.protocol;

import fr.uge.chatdeau.UGEncrypt.PublicKeyRSA;

import java.util.List;

public record Peer(PublicKeyRSA publicKey, String ip, int port, List<Neighbor> neighbors) {}
