// Keeps the latest assistant message visible while replies stream.

export class ChatFollow {
  static NEAR = 120;

  static start(root) {
    const messages = root ? root.querySelector("#ns-msgs") : null;
    const inputBar = root ? root.querySelector(".ns-inputbar") : null;
    if (!messages || !inputBar) {
      return;
    }
    ChatFollow.messages = messages;
    ChatFollow.inputBar = inputBar;
    ChatFollow.atEnd = ChatFollow.isAtEnd();
    window.addEventListener("scroll", ChatFollow.remember, { passive: true });
    window.addEventListener("resize", ChatFollow.remember);
    const observer = new MutationObserver(ChatFollow.follow);
    observer.observe(messages, { childList: true, subtree: true, characterData: true });
  }

  static remember() {
    ChatFollow.atEnd = ChatFollow.isAtEnd();
  }

  static barOnScreen() {
    const bar = ChatFollow.inputBar.getBoundingClientRect();
    return bar.top < window.innerHeight && bar.bottom > 0;
  }

  static gap() {
    const end = ChatFollow.messages.getBoundingClientRect().bottom;
    return end - ChatFollow.inputBar.getBoundingClientRect().top;
  }

  static isAtEnd() {
    return ChatFollow.barOnScreen() && ChatFollow.gap() < ChatFollow.NEAR;
  }

  static follow() {
    const typing = ChatFollow.inputBar.contains(document.activeElement);
    if (!ChatFollow.barOnScreen() || !(ChatFollow.atEnd || typing)) {
      return;
    }
    const gap = ChatFollow.gap();
    if (gap > 0) {
      window.scrollBy(0, gap);
    }
    ChatFollow.atEnd = true;
  }
}
