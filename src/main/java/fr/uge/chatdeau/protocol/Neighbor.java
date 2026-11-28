package fr.uge.chatdeau.protocol;

import fr.uge.chatdeau.UGEncrypt.PublicKeyRSA;

public record Neighbor(PublicKeyRSA publicKey) {}
