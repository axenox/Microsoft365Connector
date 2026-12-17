<?php

declare(strict_types=1);

namespace axenox\Microsoft365Connector\AzureGraphMock;

use Closure;
use InvalidArgumentException;

/**
 * Parses the subset of OData filters used by the local sync tests.
 */
final class ODataFilter
{
    private array $tokens;
    private int $position = 0;

    /**
     * Splits the filter into tokens, keeping unknown characters so they can be rejected.
     */
    private function __construct(string $filter)
    {
        if (strlen($filter) > 4096) {
            throw new InvalidArgumentException('OData filter is too long.');
        }
        preg_match_all("/'(?:[^']|'')*'|[a-zA-Z][a-zA-Z0-9]*|[(),]|\\S/", $filter, $matches);
        $this->tokens = $matches[0];
    }

    /**
     * Builds a filter that can be applied to each test data row.
     */
    public static function compile(string $filter): Closure
    {
        $parser = new self($filter);
        $test = $parser->readOr();
        if (isset($parser->tokens[$parser->position])) {
            throw new InvalidArgumentException('Unexpected end of OData expression.');
        }
        return $test;
    }

    /**
     * Reads OR alternatives, treating each AND group as a single condition.
     */
    private function readOr(): Closure
    {
        $parts = [$this->readAnd()];
        while ($this->take('or')) {
            $parts[] = $this->readAnd();
        }
        return static function (array $row) use ($parts): bool {
            foreach ($parts as $part) {
                if ($part($row)) {
                    return true;
                }
            }
            return false;
        };
    }

    /**
     * Reads conditions that must all match.
     */
    private function readAnd(): Closure
    {
        $parts = [$this->readCondition()];
        while ($this->take('and')) {
            $parts[] = $this->readCondition();
        }
        return static function (array $row) use ($parts): bool {
            foreach ($parts as $part) {
                if (!$part($row)) {
                    return false;
                }
            }
            return true;
        };
    }

    /**
     * Reads a group in parentheses or a comparison against a fixture field.
     */
    private function readCondition(): Closure
    {
        if ($this->take('(')) {
            $test = $this->readOr();
            $this->expect(')');
            return $test;
        }

        $field = $this->tokens[$this->position++] ?? '';
        if (!in_array($field, ['id', 'userPrincipalName', 'mail', 'accountEnabled', 'displayName'], true)) {
            throw new InvalidArgumentException('Unsupported OData filter field.');
        }
        if ($this->take('eq')) {
            $values = [$this->readValue($field)];
        } else {
            $this->expect('in');
            $this->expect('(');
            $values = [$this->readValue($field)];
            while ($this->take(',')) {
                $values[] = $this->readValue($field);
            }
            $this->expect(')');
        }

        return static function (array $row) use ($field, $values): bool {
            $actual = $row[$field] ?? null;
            return in_array(is_string($actual) ? strtolower($actual) : $actual, $values, true);
        };
    }

    /**
     * Keeps booleans distinct from strings and unescapes doubled single quotes.
     *
     * @return bool|string
     */
    private function readValue(string $field)
    {
        $value = $this->tokens[$this->position++] ?? '';
        if ($field === 'accountEnabled' && in_array($value, ['true', 'false'], true)) {
            return $value === 'true';
        }
        if ($field !== 'accountEnabled' && preg_match("/^'(?:[^']|'')*'$/D", $value)) {
            return strtolower(str_replace("''", "'", substr($value, 1, -1)));
        }
        throw new InvalidArgumentException('Invalid OData filter value.');
    }

    /**
     * Consumes the next token only if it matches.
     */
    private function take(string $token): bool
    {
        if (($this->tokens[$this->position] ?? null) !== $token) {
            return false;
        }
        $this->position++;
        return true;
    }

    /**
     * Rejects the filter when a required token is missing.
     */
    private function expect(string $token): void
    {
        if (!$this->take($token)) {
            throw new InvalidArgumentException("Expected '$token' in OData filter.");
        }
    }
}
