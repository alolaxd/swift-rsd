import Foundation

enum PairingClientError: LocalizedError {
    case badResponse(Data?)
    case pairVerifyFailed(step: UInt8, code: UInt8?)
    case alreadyConnecting
    case unexpectedEOF
    case invalidState(expected: UInt8, got: UInt8?)
    
    var errorDescription: String? {
        switch self {
        case .badResponse(let d):
            "The device responded with a bad response: \(String(describing: d))"
        case .pairVerifyFailed(let step, let code):
            switch code {
            case 0x02:
                "The device doesn't recognize this pairing (pair-verify step \(step)). Pair the device again."
            case 0x03, 0x05:
                "The device is refusing pairing attempts for now. Wait a minute and try again."
            case 0x07:
                "The device is busy with another pairing. Try again in a moment."
            default:
                "The device rejected pair-verify at step \(step) (error \(code.map(String.init) ?? "unknown"))."
            }
        case .alreadyConnecting:
            "The device is already connecting."
        case .unexpectedEOF:
            "Unexpected EOF"
        case .invalidState(let expected, let actual):
            "Invalid state: Expected \(expected), got: \(String(describing: actual))"
        }
    }
}