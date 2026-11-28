package fr.uge.chatdeau.protocol;

public record LeaveNetworkAskPacket() implements Packet {
    @Override
    public int encodedSize() {
        return 5;
    }
}