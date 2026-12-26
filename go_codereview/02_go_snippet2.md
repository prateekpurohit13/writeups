# Go payment signature

## Problem Statement

This code builds and checks a **signed payment link**. It has three small functions.

- `buildSignatureforPayment` creates a signature for two values: a user name and an amount.
- `buildUrl` puts the user name, the amount, and the signature into a URL.
- `verifyPayment` checks whether a signature really belongs to a given user name and amount.

The signing tool is **HMAC with SHA-256**. In this you take a message and a secret key, and the function produces a fixed size string that works like a tamper proof seal. Anyone who changes the message without knowing the key gets a different seal. The server holds the same secret key, so it can recompute the seal and compare.

---

## The code
Here is the code snippet

```go
 1  func buildSignatureforPayment(user string, amount int) (string){
 2      mac := hmac.New(sha256.New, []byte(key))
 3      mac.Write([]byte(user+strconv.Itoa(amount)))
 4      return hex.EncodeToString(mac.Sum(nil))
 5  }
 6
 7  func buildUrl(user string, amount int, sign string) (string) {
 8      ret := base_url+"?user="+user
 9      ret+= "&amount="+strconv.Itoa(amount)
10      ret+="&sign="+sign
11      return ret
12  }
13
14  func verifyPayment(user string, amount int, sign string) (bool) {
15      mac := hmac.New(sha256.New, []byte(key))
16      mac.Write([]byte(user+strconv.Itoa(amount)))
17      expected := mac.Sum(nil)
18      provided, err := hex.DecodeString(sign)
19      if err != nil {
20          return false
21      }
22      return hmac.Equal(expected, provided)
23  }
```
### Lets understand the code line by line
### Lines 1 to 5: creating the signature

**Line 1:** this defines the signing function. It receives a user name and an amount, and returns the signature as text.

**Line 2:** `mac := hmac.New(sha256.New, []byte(key))` creates the signing tool. `sha256.New` is the hash function it uses. `[]byte(key)` turns the secret key from a string into raw bytes.

**Line 3:** `mac.Write([]byte(user+strconv.Itoa(amount)))` feeds the message into the tool. `strconv.Itoa(amount)` turns the number into text. Then `+` glues the user name and the amount together with **no separator between them**. User `"alice"` and amount `10` produce the message text `"alice10"`.

**Line 4:** `hex.EncodeToString(mac.Sum(nil))` finishes the calculation and returns the signature as text. `mac.Sum(nil)` gives the raw signature bytes, and `hex.EncodeToString` turns those bytes into readable characters.

### Lines 7 to 12: building the URL

**Line 7:** this defines the function that builds the link. It receives the user name, the amount, and the signature, and returns a URL.

**Line 8:** `ret := base_url+"?user="+user` starts the URL with the payment page address and adds the `user` parameter by joining strings directly. The user name is dropped into the URL exactly as it is, with no escaping.

**Line 9:** `ret+= "&amount="+strconv.Itoa(amount)` adds the amount parameter.

**Line 10:** `ret+="&sign="+sign` adds the signature parameter. Since the signature is hex text, it contains only `0-9` and `a-f`, so it cannot break the URL.

**Line 11:** return the finished URL. It looks like `https://example.com/pay?user=alice&amount=10&sign=<hex>`.

### Lines 14 to 23: checking the signature

**Line 14:** this defines the verification function. It takes the user name, amount, and signature that arrived in a request, and returns `true` or `false`.

**Line 15:** creates the same signing tool with the same secret key.

**Line 16:** `mac.Write([]byte(user+strconv.Itoa(amount)))` rebuilds the same message text, gluing the user name and amount together with no separator, and feeds it into the tool.

**Line 17:** `expected := mac.Sum(nil)` gets the freshly computed signature bytes. This is what the signature **should** be for these values.

**Line 18:** `provided, err := hex.DecodeString(sign)` turns the signature from the request back from text into raw bytes. If the text is not valid hex, the next lines return `false`.

**Lines 19 to 21:** if decoding failed, the signature is rejected.

**Line 22:** `hmac.Equal(expected, provided)` compares the two signatures and returns `true` if they match. This comparison takes the same time regardless of where the bytes differ, which is the right way to compare secrets because a simple comparison can leak information through timing. This line is correct.

---

## The vulnerability

The problem is on **line 3** and **line 16**. Both functions build the message that gets signed by joining the user name and the amount with no separator between them.

A signature seals the message text, nothing more. It does not know that the first part is a user name and the second part is an amount. If two different pairs of values produce the same message text, they produce the same signature, and a signature made for one pair is also valid for the other.

These two pairs produce exactly the same text:

| User | Amount | Message text |
|---|---|---|
| `alice` | `10` | `alice10` |
| `alice1` | `0` | `alice10` |

The signature is supposed to lock the user name and the amount together. It really locks only the joined text, and that text can come from more than one pair. This falls under **Missing Field Delimiter** vulnerability where the fields are joined without anything marking where one ends and the next begins.

---

## A walkthrough with an example

Say the payment page issues a signed link for user `bob1` with amount `0`:

```
https://example.com/pay?user=bob1&amount=0&sign=<signature for the text "bob10">
```

The signed text is `bob1` followed by `0`, which is `bob10`.

The attacker now edits the link to:

```
https://example.com/pay?user=bob&amount=10&sign=<same signature>
```

The server receives `user = bob`, `amount = 10`, and the old signature. It calls `verifyPayment("bob", 10, sign)`. Line 16 builds the message `bob` followed by `10`, which is again `bob10`. The signature matches, so verification returns `true`.

The attacker started with a signature for amount zero and now has a valid signature for an amount of 10. One digit moved from the user name into the amount. The trick also works the other way round, moving digits out of the amount and into the user name to make the payment smaller.

The link can also be shifted to a completely different user. With `alice` and `10`, the text is `alice10`, which also reads as user `alice1` and amount `0`.

Whether the attacker gains money or a free account depends on how the rest of the application uses the user name and amount fields. Either way, the promise that a signature is valid for exactly one user and exactly one amount is broken.

---

## Another problem: parameter injection on line 8

**Line 8** builds the query string by pasting the user name into the URL with no escaping:

```go
ret := base_url+"?user="+user
```

In a URL query string, some characters are instructions, not text:

- `&` separates one parameter from the next.
- `=` separates a parameter name from its value.
- `#` starts a fragment. Browsers do not send anything after `#` to the server.
- `%` starts a percent encoding, and `+` turns into a space when the server decodes the query.

So a user name containing one of these characters changes the shape of the URL, not just the value of `user`.

Suppose a user name can be chosen at sign-up, and someone registers `alice&amount=1`. Lines 8 to 10 then build:

```
https://example.com/pay?user=alice&amount=1&amount=10&sign=3f9a...
```

The link now has two `amount` parameters: the injected `amount=1` and the real `amount=10`. What happens next depends on the parser:

- Go's `r.URL.Query().Get("amount")` returns the first one, `1`.
- Many other frameworks and proxies return the last one, `10`.
- Some parsers error out, and some combine them.

So the payment page can display or charge a different amount than the one the signature was computed over. The signature was made over the raw text `"alice&amount=1"+"10"` while the server later verifies the parsed values `user = "alice"` and `amount = "1"` or `"10"`. The values that were signed and the values that are used no longer match. In a flow where one layer checks the signature over one parsing and another layer charges or credits using a different parsing, that gap is enough to bypass the check or change the amount.

Two smaller effects of the same missing escape:

- A user name `alice#x` produces `...?user=alice#x&amount=10&sign=...`. Everything after `#` is a fragment that never reaches the server, so the server receives only `user=alice` and no amount or sign.
- A user name with a space or `+` changes value silently when the server URL-decodes it.

In weakness categories, this is **CWE-116: improper encoding**, and the practical result is parameter injection on the query string.

---

## The fix

The message that gets signed must have exactly one possible encoding for each pair of values, and the URL must carry the values without changing them. The clean way to do both is to use Go's own query encoder.

```go
func paymentMessage(user string, amount int) string {
    v := url.Values{}
    v.Set("user", user)
    v.Set("amount", strconv.Itoa(amount))
    return v.Encode()
}

func buildSignatureforPayment(user string, amount int) string {
    mac := hmac.New(sha256.New, []byte(key))
    mac.Write([]byte(paymentMessage(user, amount)))
    return hex.EncodeToString(mac.Sum(nil))
}

func buildUrl(user string, amount int, sign string) string {
    v := url.Values{}
    v.Set("user", user)
    v.Set("amount", strconv.Itoa(amount))
    v.Set("sign", sign)
    return base_url + "?" + v.Encode()
}

func verifyPayment(user string, amount int, sign string) bool {
    mac := hmac.New(sha256.New, []byte(key))
    mac.Write([]byte(paymentMessage(user, amount)))
    expected := mac.Sum(nil)
    provided, err := hex.DecodeString(sign)
    if err != nil {
        return false
    }
    return hmac.Equal(expected, provided)
}
```

How this works:

- `v.Encode()` turns the pair into the text `amount=10&user=alice`. Every field has a name, so a reader can always tell where one field ends and the next one starts. The ambiguity from lines 3 and 16 is gone.
- Percent encoding escapes `&`, `=`, `#`, `%`, and spaces inside values. A user name like `alice&amount=1` becomes `user=alice%26amount%3D1`, so the server reads it back as the single value `alice&amount=1` and cannot be tricked into seeing a second `amount` parameter. The parameter injection on line 8 is gone.
- `v.Encode()` always orders the fields the same way, so the signer and the verifier produce exactly the same text for the same pair.
- The URL is built with the same encoder, so what travels in the link is byte for byte the same encoding that was signed.

A shorter alternative is to put the length of the user name before it, which tells the verifier exactly where the user name stops:

```go
msg := strconv.Itoa(len(user)) + ":" + user + strconv.Itoa(amount)
// user "alice",  amount 10  ->  "5:alice10"
// user "alice1", amount 0   ->  "6:alice10"
```

A plain separator like `alice:10` is also better than nothing, but it fails if user names are allowed to contain `:`. That is why a length prefix or `url.Values` is safer.
