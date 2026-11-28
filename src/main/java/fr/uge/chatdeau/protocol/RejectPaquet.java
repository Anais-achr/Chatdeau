package fr.uge.chatdeau.protocol;

public record RejectPaquet() implements Packet {
    @Override
    public int encodedSize() {
        return 5;
    }
}
