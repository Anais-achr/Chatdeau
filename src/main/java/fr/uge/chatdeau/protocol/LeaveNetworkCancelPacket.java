package fr.uge.chatdeau.protocol;

public record LeaveNetworkCancelPacket() implements Packet {
    @Override
    public int encodedSize() {
        return 5;
    }
}