<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/setup.php';

final class TestRunner
{
    private int $passed = 0;
    private int $failed = 0;

    public function assertTrue(bool $condition, string $message): void
    {
        if ($condition) {
            $this->passed++;
            return;
        }
        $this->failed++;
        fwrite(STDERR, "[FAIL] {$message}\n");
    }

    public function assertSame(mixed $expected, mixed $actual, string $message): void
    {
        if ($expected === $actual) {
            $this->passed++;
            return;
        }
        $this->failed++;
        fwrite(
            STDERR,
            sprintf(
                "[FAIL] %s (expected=%s, actual=%s)\n",
                $message,
                var_export($expected, true),
                var_export($actual, true)
            )
        );
    }

    /**
     * @param class-string<\Throwable> $exceptionClass
     */
    public function assertThrows(string $exceptionClass, callable $fn, string $message): void
    {
        try {
            $fn();
        } catch (\Throwable $e) {
            if ($e instanceof $exceptionClass) {
                $this->passed++;
                return;
            }
            $this->failed++;
            fwrite(
                STDERR,
                sprintf("[FAIL] %s (expected %s, got %s: %s)\n", $message, $exceptionClass, $e::class, $e->getMessage())
            );
            return;
        }

        $this->failed++;
        fwrite(STDERR, sprintf("[FAIL] %s (expected %s, no exception thrown)\n", $message, $exceptionClass));
    }

    public function finish(string $suiteName): void
    {
        if ($this->failed > 0) {
            fwrite(STDERR, sprintf("Suite %s FAILED (%d passed, %d failed)\n", $suiteName, $this->passed, $this->failed));
            exit(1);
        }
        fwrite(STDOUT, sprintf("Suite %s PASSED (%d assertions)\n", $suiteName, $this->passed));
    }
}
