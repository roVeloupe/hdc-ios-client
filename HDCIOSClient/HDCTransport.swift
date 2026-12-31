import Foundation
import Network

final class HDCTransport {
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "hdc.transport")
    private let frameContinuation: AsyncThrowingStream<HDCFrame, Error>.Continuation
    private var frameIterator: AsyncThrowingStream<HDCFrame, Error>.Iterator
    private let reader = HDCFrameReader()
    private var started = false

    private init(connection: NWConnection) {
        self.connection = connection
        let stream = AsyncThrowingStream<HDCFrame, Error>.makeStream()
        self.frameContinuation = stream.continuation
        self.frameIterator = stream.stream.makeAsyncIterator()
    }

    static func connect(host: String, port: UInt16, timeout: Duration = .seconds(10)) async throws -> HDCTransport {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { throw URLError(.badURL) }
        let transport = HDCTransport(connection: NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp))
        try await transport.start(timeout: timeout)
        return transport
    }

    private func start(timeout: Duration) async throws {
        do {
            try await withThrowingTaskGroup(of: Void.self) { group in
                group.addTask {
                    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                        var resolved = false
                        self.connection.stateUpdateHandler = { [weak self] state in
                            switch state {
                            case .ready:
                                guard let self, !self.started, !resolved else { return }
                                resolved = true
                                self.started = true
                                self.receive()
                                continuation.resume()
                            case .failed(let error):
                                guard !resolved else { return }
                                resolved = true
                                continuation.resume(throwing: error)
                            case .cancelled:
                                guard !resolved else { return }
                                resolved = true
                                continuation.resume(throwing: CancellationError())
                            default: break
                            }
                        }
                        self.connection.start(queue: self.queue)
                    }
                }
                group.addTask {
                    try await Task.sleep(for: timeout)
                    throw URLError(.timedOut)
                }
                try await group.next()
                group.cancelAll()
            }
        } catch {
            connection.cancel()
            throw error
        }
    }

    func send(_ data: Data) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            connection.send(content: data, completion: .contentProcessed { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume() }
            })
        }
    }

    func nextFrame(timeout: Duration = .seconds(10)) async throws -> HDCFrame {
        try await withThrowingTaskGroup(of: HDCFrame?.self) { group in
            group.addTask { try await self.frameIterator.next() }
            group.addTask { try await Task.sleep(for: timeout); throw URLError(.timedOut) }
            let result = try await group.next() ?? nil
            group.cancelAll()
            guard let result else { throw HDCProtocolError.malformedFrame("连接已关闭") }
            return result
        }
    }

    func close() {
        frameContinuation.finish()
        connection.cancel()
    }

    private func receive() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 128 * 1024) { [weak self] data, _, complete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                do {
                    for frame in try self.reader.append(data) { self.frameContinuation.yield(frame) }
                } catch {
                    self.frameContinuation.finish(throwing: error)
                    self.connection.cancel()
                    return
                }
            }
            if let error {
                self.frameContinuation.finish(throwing: error)
            } else if complete {
                self.frameContinuation.finish()
            } else {
                self.receive()
            }
        }
    }
}
