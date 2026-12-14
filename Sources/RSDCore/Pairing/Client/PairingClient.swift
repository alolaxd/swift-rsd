import Foundation
import CryptoKit
@_spi(Package) import RSDShared
import TLV

actor PairingClient {
    private var isConnecting = false
    
    private let stream: PacketByteStream<RPPairingPacket>
    
    private let pairingFile: RPPairingFile
    
    private var encryptionKey: SymmetricKey?
    private var cryptoSession: PairingCryptoSession?
    
    init(stream: any ByteStream, pairingFile: RPPairingFile) {
        self.pairingFile = pairingFile
        self.stream = PacketByteStream(wrapping: stream)
    }
    
    internal func connect() async throws {
        guard !isConnecting else { throw PairingClientError.alreadyConnecting }
    
        isConnecting = true
        defer { isConnecting = false }
        
        try await self.attemptPairVerify()
        try await self.validatePairing()
    }

    internal func createTCPListener() async throws -> (port: UInt16, psk: SymmetricKey) {
        guard let encryptionKey, let cryptoSession else {
            throw RSDError.invalidState("Pair-Verify must be completed before creating a TCP listener")
        }

        let keyData = encryptionKey.withUnsafeBytes { Data($0) }
        let request = try CreateListenerRequest.createJSON(key: keyData)
        let ciphertext = try cryptoSession.encryptRequest(request)
        try await stream.sendEncrypted(ciphertext)

        let packet = try await stream.receivePacket()
        guard let encryptedResponse = try unwrapEncryptedEnvelope(packet.contents) else {
            throw PairingClientError.badResponse(packet.contents)
        }
        let plaintext = try cryptoSession.decryptResponse(encryptedResponse)
        let responseData = try Self.listenerResponseData(from: plaintext)
        let response = try JSONDecoder().decode(
            CreateListenerResponse.self,
            from: responseData
        )
        let port = response.createListener.port

        return (port, encryptionKey)
    }
    
    @discardableResult
    private func sendRequest(_ data: Data) async throws -> Data? {
        try await stream.sendPlain(data)
        let packet = try await stream.receivePacket()
        let response = try unwrapEnvelope(packet.contents)
        return response
    }
    
    private func attemptPairVerify() async throws {
        let response = try await sendRequest(try RPPairingMessage.createPairVerify())
        guard let response else { throw PairingClientError.badResponse(nil) }
        guard let object = try? JSONSerialization.jsonObject(with: response) as? [String: Any],
              object["response"] != nil else {
            throw PairingClientError.badResponse(response)
        }
    }
    
    private func sendPairingData(tlv8Items: [TLV8Item], startNewSession: Bool = true) async throws -> [TLV8Item] {
        let tlv8Data = TLV8.serialize(items: tlv8Items)
        let requestData = try RPPairingMessage.createPairingData(
            with: tlv8Data,
            startNewSession: startNewSession
        )
        
        guard let responseData = try await sendRequest(requestData) else {
            throw PairingClientError.badResponse(nil)
        }
        
        guard let object = try? JSONSerialization.jsonObject(with: responseData) as? [String: Any],
              let event = object["event"] as? [String: Any],
              let wrapper = event["_0"] as? [String: Any],
              let pairingData = wrapper["pairingData"] as? [String: Any],
              let payload = pairingData["_0"] as? [String: Any],
              let encoded = payload["data"] as? String,
              let tlv8Data = Data(base64Encoded: encoded) else {
            throw PairingClientError.badResponse(responseData)
        }
        
        return try TLV8.deserialize(input: tlv8Data)
    }
    
    private func sendPairVerifyFailed() async throws {
        try await stream.sendPlain(try RPPairingMessage.createPairVerifyFailed())
    }
    
    private func validatePairing() async throws {
        let pairVerifySession = PairVerifySession(pairingFile: self.pairingFile)
        
        let initialPayload = pairVerifySession.initialTLV8Payload()
        let devicePublicKeyTLV8 = try await sendPairingData(tlv8Items: initialPayload)

        if let error = devicePublicKeyTLV8.first(where: { $0.type == .errorResponse }) {
            try? await sendPairVerifyFailed()
            throw PairingClientError.pairVerifyFailed(step: 2, code: error.value.first)
        }

        try validateTLV8State(expected: 0x02, items: devicePublicKeyTLV8)
        
        guard let devicePublicKeyData = devicePublicKeyTLV8.first(where: { $0.type == .publicKey })?.value else {
            throw PairingClientError.badResponse(nil)
        }

        let devicePublicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: devicePublicKeyData)
        
        let keyExchange = try pairVerifySession.keyExchangeTLV8Payload(
            devicePublicKey: devicePublicKey
        )
        let verificationTLV8 = try await sendPairingData(
            tlv8Items: keyExchange.tlv8Items,
            startNewSession: false
        )
        
        if let error = verificationTLV8.first(where: { $0.type == .errorResponse }) {
            try? await sendPairVerifyFailed()
            throw PairingClientError.pairVerifyFailed(step: 4, code: error.value.first)
        }
        
        try validateTLV8State(expected: 0x04, items: verificationTLV8)
        
        self.encryptionKey = keyExchange.encryptionKey
        self.cryptoSession = PairingCryptoSession(
            encryptionKey: keyExchange.encryptionKey
        )
    }

    private static func listenerResponseData(from plaintext: Data) throws -> Data {
        guard
            let root = try JSONSerialization.jsonObject(with: plaintext) as? [String: Any],
            let response = root["response"] as? [String: Any],
            let payload = response["_1"]
        else {
            throw PairingClientError.badResponse(plaintext)
        }

        if let string = payload as? String {
            return Data(string.utf8)
        }

        return try JSONSerialization.data(
            withJSONObject: payload,
            options: [.fragmentsAllowed]
        )
    }
    
    private func validateTLV8State(expected: UInt8, items: [TLV8Item]) throws {
        guard let state = items.first(where: { $0.type == .state }) else {
            throw PairingClientError.invalidState(expected: expected, got: nil)
        }
        
        guard state.value == Data([expected]) else {
            throw PairingClientError.invalidState(expected: expected, got: state.value.first)
        }
    }
}