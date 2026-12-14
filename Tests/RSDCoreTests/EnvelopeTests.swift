import Foundation
import Testing
@_spi(Package) import RSDShared

@Suite("Envelopes")
struct EnvelopeTests {
    @Test func encryptedEnvelopeRoundTrips() throws {
        let ciphertext = Data((0..<64).map { UInt8($0) })
        let envelope = try wrapInEncryptedEnvelope(ciphertext, sequenceNumber: 3)
        #expect(try unwrapEncryptedEnvelope(envelope) == ciphertext)

        let object = try JSONSerialization.jsonObject(with: envelope) as? [String: Any]
        #expect(object?["sequenceNumber"] as? Int == 3)
        #expect(object?["originatedBy"] as? String == "host")
    }

    @Test func createListenerRequestIncludesPeerInfo() throws {
        let data = try CreateListenerRequest.createJSON(key: Data([1, 2, 3]))
        let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        let request = (object?["request"] as? [String: Any])?["_0"] as? [String: Any]
        let listener = request?["createListener"] as? [String: Any]
        #expect(listener?["key"] as? String == "AQID")
        #expect(listener?["transportProtocolType"] as? String == "tcp")
        let peers = listener?["peerConnectionsInfo"] as? [[String: Any]]
        #expect(peers?.first?["owningProcessName"] as? String == "CoreDeviceService")
    }
}
