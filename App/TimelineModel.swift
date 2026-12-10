import Foundation
import MatrixRustSDK

/// Live timeline of one room: text messages, "Cannot decrypt" for UTDs, send.
@MainActor
final class TimelineModel: ObservableObject {
    struct Row: Identifiable { let id: String; let sender: String; let text: String; let isOwn: Bool; let isUTD: Bool }

    @Published var rows: [Row] = []
    @Published var error: String?

    private var timeline: Timeline?
    private var items: [TimelineItem] = []
    private var handle: TaskHandle?

    func load(room: Room) async {
        do {
            let timeline = try await room.timeline()
            self.timeline = timeline
            handle = await timeline.addListener(listener: TimelineDiffListener { diffs in
                Task { @MainActor [weak self] in self?.apply(diffs) }
            })
            _ = try await timeline.paginateBackwards(numEvents: 50)
        } catch {
            self.error = "Timeline: \(error)"
        }
    }

    func send(_ text: String) async {
        guard let timeline, !text.isEmpty else { return }
        do {
            let content = messageEventContentFromMarkdown(md: text)
            _ = try await timeline.send(msg: content)
        } catch {
            self.error = "Send: \(error)"
        }
    }

    func stop() { handle?.cancel(); handle = nil }

    private func apply(_ diffs: [TimelineDiff]) {
        for diff in diffs {
            switch diff {
            case let .append(values): items.append(contentsOf: values)
            case .clear: items.removeAll()
            case let .pushFront(value): items.insert(value, at: 0)
            case let .pushBack(value): items.append(value)
            case .popFront: if !items.isEmpty { items.removeFirst() }
            case .popBack: if !items.isEmpty { items.removeLast() }
            case let .insert(index, value): items.insert(value, at: Int(index))
            case let .set(index, value): items[Int(index)] = value
            case let .remove(index): items.remove(at: Int(index))
            case let .truncate(length): items.removeSubrange(Int(length)...)
            case let .reset(values): items = values
            }
        }
        rows = items.compactMap(Self.row)
    }

    private static func row(_ item: TimelineItem) -> Row? {
        guard let event = item.asEvent(), case let .msgLike(content) = event.content else { return nil }
        let id = item.uniqueId().id
        switch content.kind {
        case let .message(message):
            let text: String
            if case let .text(t) = message.msgType { text = t.body } else { text = message.body }
            return Row(id: id, sender: event.sender, text: text, isOwn: event.isOwn, isUTD: false)
        case .unableToDecrypt:
            return Row(id: id, sender: event.sender, text: "Cannot decrypt", isOwn: event.isOwn, isUTD: true)
        default:
            return nil
        }
    }
}

final class TimelineDiffListener: TimelineListener, @unchecked Sendable {
    let handler: ([TimelineDiff]) -> Void
    init(_ handler: @escaping ([TimelineDiff]) -> Void) { self.handler = handler }
    func onUpdate(diff: [TimelineDiff]) { handler(diff) }
}
