
"""Reproducible local admission experiment for Practice 08."""

from app.practice08.limiter import FixedWindowLimiter
from app.practice08.settings import LimitSettings


class ManualClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def experiment():
    clock = ManualClock()
    limiter = FixedWindowLimiter(
        LimitSettings(5, 60), clock
    )

    before_calls = 0
    after_calls = 0
    rejected = 0

    def expensive_step():
        return None

    for _ in range(8):
        expensive_step()
        before_calls += 1

    print("PRACTICE 08 - LOCAL EXPERIMENT")
    print("Policy: N=5, T=60 seconds")
    print("Synthetic requests: 8")
    print()

    for attempt in range(1, 9):
        decision = limiter.admit()

        if decision.allowed:
            expensive_step()
            after_calls += 1
            print(f"Attempt {attempt}: ADMITTED")
        else:
            rejected += 1
            print(f"Attempt {attempt}: REJECTED")

    print()
    print("Before limiter:")
    print("Admitted:", before_calls)
    print("Rejected: 0")
    print("Expensive step calls:", before_calls)

    print()
    print("After limiter:")
    print("Admitted:", after_calls)
    print("Rejected:", rejected)
    print("Expensive step calls:", after_calls)

    reduction = (before_calls - after_calls) / before_calls * 100
    print(f"Call reduction: {reduction:.1f}%")

    clock.now = 59.9
    assert not limiter.admit().allowed
    print("At t=59.9: REJECTED")

    clock.now = 60.0
    assert limiter.admit().allowed
    print("At t=60.0: ADMITTED")

    assert before_calls == 8
    assert after_calls == 5
    assert rejected == 3

    print()
    print("EXPERIMENT PASSED")


if __name__ == "__main__":
    experiment()
