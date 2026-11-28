package fr.uge.chatdeau.protocol;

public record LeaveNetworkDonePacket() implements Packet {
    @Override
    public int encodedSize() {
        return 5;
    }
}