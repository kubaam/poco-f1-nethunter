# Sign-in
1. The intranet sends the browser to Dex with `scope=openid groups`.
2. Dex sends the person to the company directory.
3. The directory confirms the person and returns their groups.
4. Dex returns a one-time code, the intranet swaps it for a signed ID token with a `groups` claim.

Directory down: new sign-ins fail with an error page, people already signed in keep working until their token
expires. Keep one break-glass account outside the directory.
