import Foundation

struct EnrollmentResult: Equatable {
    let name: String?
    let assetTag: String?
}

enum EnrollmentError: LocalizedError {
    case expired
    case rejected(String)
    case unreachable(String)
    case insecure(String)
    case redirected(String, Int)
    case unexpectedReply(String, Int)

    var errorDescription: String? {
        switch self {
        case .redirected(let host, let status):
            return "\(host) sent the registration to a different address (HTTP \(status)), "
                + "so this device was not registered. Open the DevMonitor website at its "
                + "main address, create a new link and try again."
        case .unexpectedReply(let host, let status):
            return "\(host) did not confirm the registration (HTTP \(status)), so this device "
                + "was not registered. Check that the link came from the DevMonitor website "
                + "and try again."
        case .expired:
            return "This registration link has expired or was already used. "
                + "Create a new one on the DevMonitor website and try again."
        case .rejected(let message):
            return message
        case .unreachable(let host):
            return "Could not reach the DevMonitor server at \(host). "
                + "Check your internet connection and try again."
        case .insecure(let host):
            return "The secure connection to \(host) could not be verified."
        }
    }
}

enum EnrollmentClient {
    private static let certificateErrors: Set<URLError.Code> = [
        .serverCertificateUntrusted, .serverCertificateHasBadDate,
        .serverCertificateHasUnknownRoot, .serverCertificateNotYetValid,
        .secureConnectionFailed, .appTransportSecurityRequiresSecureConnection,
    ]

    static func submit(link: EnrollmentLink, payload: [String: Any]) async throws -> EnrollmentResult {
        var request = URLRequest(url: link.submissionURL, timeoutInterval: 20)
        request.httpMethod = "POST"
        request.setValue("Bearer \(link.token)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("DevMonitorAgent/1.0.0 (iOS)", forHTTPHeaderField: "User-Agent")
        request.httpBody = try JSONSerialization.data(withJSONObject: payload)

        let exchange: (Data, URLResponse)
        do {
            exchange = try await URLSession.shared.data(for: request, delegate: NoRedirects.shared)
        } catch let error as URLError where certificateErrors.contains(error.code) {
            throw EnrollmentError.insecure(link.host)
        } catch {
            throw EnrollmentError.unreachable(link.host)
        }
        let (data, response) = exchange
        return try interpret(status: (response as? HTTPURLResponse)?.statusCode ?? 0,
                             data: data, host: link.host)
    }

    /// Only the server's own JSON confirmation counts as registered. A redirect is
    /// never followed (URLSession would turn the POST into a GET and could land on
    /// an HTML page answering 200), and a 2xx reply without a device id is refused,
    /// so the app never shows "Registered" for a device the server did not store.
    static func interpret(status: Int, data: Data, host: String) throws -> EnrollmentResult {
        let body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        switch status {
        case 200, 201:
            guard body?["device_id"] is NSNumber else {
                throw EnrollmentError.unexpectedReply(host, status)
            }
            return EnrollmentResult(name: body?["name"] as? String, assetTag: body?["asset_tag"] as? String)
        case 300..<400:
            throw EnrollmentError.redirected(host, status)
        case 401:
            throw EnrollmentError.expired
        default:
            throw EnrollmentError.rejected(
                body?["error"] as? String ?? "The server rejected the registration (HTTP \(status)).")
        }
    }
}

/// Refuses HTTP redirects so the 3xx response itself is returned to the caller.
private final class NoRedirects: NSObject, URLSessionTaskDelegate {
    static let shared = NoRedirects()

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
