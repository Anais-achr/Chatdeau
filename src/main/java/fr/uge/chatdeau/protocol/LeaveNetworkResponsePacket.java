package fr.uge.chatdeau.protocol;

public record LeaveNetworkResponsePacket(boolean accepted) implements Packet {
    @Override
    public int encodedSize() {
        return 6;
    }
}