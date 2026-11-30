"""ToolFailure: raise inside a tool; the wrapper turns it into an error envelope."""
from .result import err


class ToolFailure(Exception):
    def __init__(self, summary, *, cause="", retry="", stop="", next_actions=None, data=None):
        super().__init__(summary)
        self.summary, self.cause, self.retry, self.stop = summary, cause, retry, stop
        self.next_actions, self.data = next_actions, data

    def envelope(self) -> dict:
        return err(self.summary, cause=self.cause, retry=self.retry, stop=self.stop,
                   next_actions=self.next_actions, data=self.data)
