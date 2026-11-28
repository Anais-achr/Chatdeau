package fr.uge.chatdeau;

import fr.uge.chatdeau.protocol.*;
import fr.uge.chatdeau.reader.*;

import java.nio.ByteBuffer;

public class PacketDecoder {

    private PacketDecoder() {
    }

    public static Packet decode(Frame frame) {
        return switch (frame.type) {
            case HELLO -> decode(frame.payload, new HelloReader());
            case CHALLENGE -> decode(frame.payload, new ChallengeReader());
            case RESPONSE -> decode(frame.payload, new ResponseReader());
            case ACCEPT -> decode(frame.payload, new AcceptReader());
            case REJECT -> new RejectPaquet();
            case PEERS_UPDATE -> decode(frame.payload, new PeersUpdateReader());
            case MSG_OPEN -> decode(frame.payload, new MsgOpenReader());
            case MSG_SECURE -> decode(frame.payload, new MsgSecureReader());
            case BYE -> throw new IllegalStateException("BYE non supporté");
            case LEAVE_NETWORK_ASK -> new LeaveNetworkAskPacket();
            case LEAVE_NETWORK_RESPONSE -> decode(frame.payload, new LeaveNetworkResponseReader());
            case LEAVE_NETWORK_CANCEL -> new LeaveNetworkCancelPacket();
            case LEAVE_NETWORK_CONFIRM -> decode(frame.payload, new LeaveNetworkConfirmReader());
            case LEAVE_NETWORK_DONE -> new LeaveNetworkDonePacket();
            case REMOVE_NODE -> decode(frame.payload, new RemoveNodeReader());
        };
    }

    private static <T extends Packet> T decode(ByteBuffer payload, Reader<T> reader) {
        var buf = ByteBuffer.allocate(payload.remaining());
        buf.put(payload.duplicate());
        // buf est maintenant en write mode avec les données dedans
        if (reader.process(buf) != Reader.ProcessStatus.DONE) {
            throw new IllegalStateException("Décodage incomplet pour " + reader.getClass().getSimpleName());
        }
        return reader.get();
    }
}