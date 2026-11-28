package fr.uge.chatdeau.protocol;

import fr.uge.chatdeau.UGEncrypt;
import fr.uge.chatdeau.UGEncrypt.PublicKeyRSA;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;

public record MsgOpenPacket(List<PublicKeyRSA> path, int currentHop, String message) implements Packet {

    // clé publique du noeud actuel
    public PublicKeyRSA currentTarget() {
        return path.get(currentHop);
    }

    // verifie si on est le dertinataire du message
    public boolean isFinalDestination(){
        return currentHop + 1 == path.size();
    }

    // paquet pour le noeud suivant
    public MsgOpenPacket nextHop(){
        return new MsgOpenPacket(path,currentHop + 1, message);
    }

    @Override
    public int encodedSize() {
        var size = 5 + Short.BYTES; // frameLen+opcode + path_len
        for (var key : path) {
            var buf = ByteBuffer.allocate(UGEncrypt.MAX_PUBLIC_KEY_SIZE);
            key.to(buf);
            buf.flip();
            size += Short.BYTES + buf.remaining();
        }
        size += Short.BYTES;  // current_hop
        size += Integer.BYTES; // payload_len
        size += message.getBytes(StandardCharsets.UTF_8).length;
        return size;
    }
}
