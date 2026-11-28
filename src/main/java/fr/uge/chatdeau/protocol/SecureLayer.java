package fr.uge.chatdeau.protocol;

import fr.uge.chatdeau.UGEncrypt;
import fr.uge.chatdeau.UGEncrypt.PublicKeyRSA;
import fr.uge.chatdeau.UGEncrypt.PrivateKeyRSA;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

public record SecureLayer(List<Instruction> instructions) {

    public sealed interface Instruction permits PassForward, Message {
    }

    public record PassForward(PublicKeyRSA nextKey, ByteBuffer payload) implements Instruction {
    }

    public record Message(String content) implements Instruction {
    }

    public ByteBuffer serialize() {
        int size = Short.BYTES;
        for (var instr : instructions) {
            size += 1;
            switch (instr) {
                case PassForward pf -> {
                    var nk = encodeKey(pf.nextKey());
                    size += Short.BYTES + nk.remaining();
                    size += Integer.BYTES + pf.payload().remaining();
                }
                case Message m -> {
                    size += Integer.BYTES + m.content().getBytes(StandardCharsets.UTF_8).length;
                }
            }
        }

        var buf = ByteBuffer.allocate(size);
        buf.putShort((short) instructions.size());

        for (var instr : instructions) {
            switch (instr) {
                case PassForward pf -> {
                    var nk = encodeKey(pf.nextKey());
                    buf.put((byte) 0x01);
                    buf.putShort((short) nk.remaining());
                    buf.put(nk);
                    buf.putInt(pf.payload().remaining());
                    buf.put(pf.payload().duplicate());
                }
                case Message m -> {
                    var msg = m.content().getBytes(StandardCharsets.UTF_8);
                    buf.put((byte) 0x02);
                    buf.putInt(msg.length);
                    buf.put(msg);
                }
            }
        }
        buf.flip();
        return buf;
    }

    public static SecureLayer deserialize(ByteBuffer data) throws Exception {
        Objects.requireNonNull(data);
        var buf = data.duplicate();
        short count = buf.getShort();
        var instructions = new ArrayList<Instruction>();

        for (int i = 0; i < count; i++) {
            byte opcode = buf.get();
            switch (opcode) {
                case 0x01 -> {
                    short nkLen = buf.getShort();
                    var nkBuf = ByteBuffer.allocate(nkLen);
                    buf.get(nkBuf.array());
                    var nextKey = PublicKeyRSA.from(nkBuf);
                    int payloadLen = buf.getInt();
                    var payload = ByteBuffer.allocate(payloadLen);
                    buf.get(payload.array());
                    payload.limit(payloadLen);
                    instructions.add(new PassForward(nextKey, payload));
                }
                case 0x02 -> {
                    int msgLen = buf.getInt();
                    var msgBytes = new byte[msgLen];
                    buf.get(msgBytes);
                    instructions.add(new Message(new String(msgBytes, StandardCharsets.UTF_8)));
                }
                default -> throw new Exception("Opcode inconnu : " + opcode);
            }
        }
        return new SecureLayer(List.copyOf(instructions));
    }

    public static ByteBuffer encryptBlocs(ByteBuffer data, PublicKeyRSA key) throws Exception {
        Objects.requireNonNull(key);
        Objects.requireNonNull(data);

        var src = data.duplicate();
        var framed = ByteBuffer.allocate(Integer.BYTES + src.remaining());
        framed.putInt(src.remaining());
        framed.put(src);
        framed.flip();

        int nbBlocs = (int) Math.ceil((double) framed.remaining() / UGEncrypt.MAX_ENCRYPT_BLOCK_SIZE);
        var result = ByteBuffer.allocate(nbBlocs * UGEncrypt.KEY_SIZE_BYTES);

        while (framed.hasRemaining()) {
            int len = Math.min(UGEncrypt.MAX_ENCRYPT_BLOCK_SIZE, framed.remaining());
            var plain = framed.slice(framed.position(), len);
            framed.position(framed.position() + len);
            var cipher = ByteBuffer.allocate(UGEncrypt.KEY_SIZE_BYTES);
            key.encrypt(plain, cipher);
            cipher.flip();
            result.put(cipher);
        }

        result.flip();
        return result;
    }

    public static ByteBuffer decryptBlocs(ByteBuffer blocs, PrivateKeyRSA key) throws Exception {
        Objects.requireNonNull(key);
        Objects.requireNonNull(blocs);
        var src = blocs.duplicate();
        if (src.remaining() % UGEncrypt.KEY_SIZE_BYTES != 0) {
            throw new IllegalArgumentException("blocs.remaining() doit être multiple de KEY_SIZE_BYTES");
        }

        int nbBlocs = src.remaining() / UGEncrypt.KEY_SIZE_BYTES;
        var temp = ByteBuffer.allocate(nbBlocs * UGEncrypt.KEY_SIZE_BYTES);

        while (src.hasRemaining()) {
            var cipher = src.slice(src.position(), UGEncrypt.KEY_SIZE_BYTES);
            src.position(src.position() + UGEncrypt.KEY_SIZE_BYTES);
            var plain = ByteBuffer.allocate(UGEncrypt.KEY_SIZE_BYTES);
            key.decrypt(cipher, plain);
            plain.flip();
            temp.put(plain);
        }

        temp.flip();

        if (temp.remaining() < Integer.BYTES) {
            throw new IllegalStateException("Payload déchiffré invalide");
        }
        int realSize = temp.getInt();
        if (realSize < 0 || realSize > temp.remaining()) {
            throw new IllegalStateException("Taille payload invalide");
        }

        var result = ByteBuffer.allocate(realSize);
        temp.get(result.array());
        result.limit(realSize);
        return result;
    }

    public static ByteBuffer buildOnion(List<PublicKeyRSA> forwardPath, List<PublicKeyRSA> returnPath, String message) throws Exception {
        Objects.requireNonNull(forwardPath);
        Objects.requireNonNull(returnPath);
        Objects.requireNonNull(message);

        var layerA = new SecureLayer(List.of(new Message("")));
        var current = encryptBlocs(layerA.serialize(), returnPath.getLast());

        for (int i = returnPath.size() - 2; i >= 0; i--) {
            var nextKey = returnPath.get(i + 1);
            var layer = new SecureLayer(List.of(new PassForward(nextKey, current)));
            current = encryptBlocs(layer.serialize(), returnPath.get(i));
        }

        var layerD = new SecureLayer(List.of(
                new Message(message),
                new PassForward(returnPath.getFirst(), current)
        ));
        current = encryptBlocs(layerD.serialize(), forwardPath.getLast());

        for (int i = forwardPath.size() - 2; i >= 0; i--) {
            var nextKey = forwardPath.get(i + 1);
            var layer = new SecureLayer(List.of(new PassForward(nextKey, current)));
            current = encryptBlocs(layer.serialize(), forwardPath.get(i));
        }

        return current;
    }

    private static ByteBuffer encodeKey(PublicKeyRSA key) {
        var buf = ByteBuffer.allocate(UGEncrypt.MAX_PUBLIC_KEY_SIZE);
        key.to(buf);
        buf.flip();
        return buf;
    }
}