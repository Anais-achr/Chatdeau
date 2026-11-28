package fr.uge.chatdeau;

import fr.uge.chatdeau.reader.FrameReader;
import fr.uge.chatdeau.reader.Reader;
import fr.uge.chatdeau.protocol.*;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.security.NoSuchAlgorithmException;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

public class PacketDecoderTest {

    private static final UGEncrypt.KeyPairRSA KP;

    static {
        try {
            KP = UGEncrypt.KeyPairRSA.generate();
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    private static fr.uge.chatdeau.reader.Frame readFrame(ByteBuffer frame) {
        var buf = ByteBuffer.allocate(frame.remaining());
        buf.put(frame.duplicate());
        var fr = new FrameReader();
        assertEquals(Reader.ProcessStatus.DONE, fr.process(buf));
        return fr.get();
    }

    @Test
    void decodeHello() {
        var packet = PacketDecoder.decode(readFrame(PacketWriter.hello(KP.publicKey(), 9090)));
        assertInstanceOf(HelloPacket.class, packet);
        assertEquals(KP.publicKey(), ((HelloPacket) packet).pubKey());
        assertEquals(9090, ((HelloPacket) packet).port());
    }

    @Test
    void decodeChallenge() {
        var nonce = ByteBuffer.allocate(256);
        for (int i = 0; i < 256; i++) nonce.put((byte) 0xCC);
        nonce.flip();
        var packet = PacketDecoder.decode(readFrame(PacketWriter.challenge(nonce)));
        assertInstanceOf(ChallengePacket.class, packet);
        assertEquals(256, ((ChallengePacket) packet).cipher().remaining());
    }

    @Test
    void decodeResponse() {
        var nonce = ByteBuffer.allocate(32);
        for (int i = 0; i < 32; i++) nonce.put((byte) 0x55);
        nonce.flip();
        var packet = PacketDecoder.decode(readFrame(PacketWriter.response(nonce)));
        assertInstanceOf(ResponsePacket.class, packet);
        assertEquals(32, ((ResponsePacket) packet).nonce().remaining());
    }

    @Test
    void decodeReject() {
        assertInstanceOf(RejectPaquet.class, PacketDecoder.decode(readFrame(PacketWriter.reject())));
    }

    @Test
    void decodeLeaveNetworkAsk() {
        assertInstanceOf(LeaveNetworkAskPacket.class,
                PacketDecoder.decode(readFrame(PacketWriter.leaveNetworkAsk())));
    }

    @Test
    void decodeLeaveNetworkCancel() {
        assertInstanceOf(LeaveNetworkCancelPacket.class,
                PacketDecoder.decode(readFrame(PacketWriter.leaveNetworkCancel())));
    }

    @Test
    void decodeLeaveNetworkDone() {
        assertInstanceOf(LeaveNetworkDonePacket.class,
                PacketDecoder.decode(readFrame(PacketWriter.leaveNetworkDone())));
    }

    @Test
    void decodeLeaveNetworkResponseTrue() {
        var packet = PacketDecoder.decode(readFrame(PacketWriter.leaveNetworkResponse(true)));
        assertInstanceOf(LeaveNetworkResponsePacket.class, packet);
        assertTrue(((LeaveNetworkResponsePacket) packet).accepted());
    }

    @Test
    void decodeLeaveNetworkResponseFalse() {
        var packet = PacketDecoder.decode(readFrame(PacketWriter.leaveNetworkResponse(false)));
        assertFalse(((LeaveNetworkResponsePacket) packet).accepted());
    }

    @Test
    void decodeRemoveNode() {
        var packet = PacketDecoder.decode(readFrame(PacketWriter.removeNode(KP.publicKey())));
        assertInstanceOf(RemoveNodePacket.class, packet);
        assertEquals(KP.publicKey(), ((RemoveNodePacket) packet).leaverKey());
    }

    @Test
    void decodeMsgOpen() {
        var path = List.of(KP.publicKey());
        var packet = PacketDecoder.decode(readFrame(PacketWriter.msgOpen(path, 0, "hello")));
        assertInstanceOf(MsgOpenPacket.class, packet);
        assertEquals("hello", ((MsgOpenPacket) packet).message());
        assertEquals(0, ((MsgOpenPacket) packet).currentHop());
    }

    @Test
    void decodeMsgSecure() {
        var blocs = ByteBuffer.allocate(256);
        for (int i = 0; i < 256; i++) blocs.put((byte) i);
        blocs.flip();
        var packet = PacketDecoder.decode(readFrame(PacketWriter.msgSecure(blocs)));
        assertInstanceOf(MsgSecurePacket.class, packet);
        assertEquals(256, ((MsgSecurePacket) packet).blocs().remaining());
    }
}