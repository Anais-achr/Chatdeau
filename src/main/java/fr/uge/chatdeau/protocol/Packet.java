package fr.uge.chatdeau.protocol;

public sealed interface Packet
        permits HelloPacket, ChallengePacket, ResponsePacket,
        AcceptPacket, RejectPaquet, PeersUpdatePacket,
        MsgOpenPacket, MsgSecurePacket,
        LeaveNetworkAskPacket, LeaveNetworkCancelPacket,
        LeaveNetworkConfirmPacket, LeaveNetworkDonePacket,
        LeaveNetworkResponsePacket, RemoveNodePacket {

    int encodedSize();
}