class SlotRules:
    """Decide if a technician action is allowed at the current time."""

    ALLOWED = frozenset({"approve", "collect"})

    def __init__(self, slot, now):
        self.__slot = slot
        self.__now = now

    def problem(self, action):
        """Return a message explaining why the action is refused, or None if it is allowed."""
        # Reflection finds a method by its name, so check the fixed list before using it.
        if action not in self.ALLOWED:
            raise ValueError("That action has no time rule.")
        return getattr(self, f"_{action}_problem")()

    def _approve_problem(self):
        return "That time slot has already passed." if self.__slot < self.__now else None

    def _collect_problem(self):
        return "Record pickup during the approved hour." if self.__slot != self.__now else None
