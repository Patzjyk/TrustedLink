Copies of the Estonian **test** trusted lists published by the Information
System Authority (RIA) at https://github.com/open-eid/test-TL, used offline by
`tests/unit/test_trusted_lists.py`:

* `tl-mp-test-EE.xml`: test "list of trusted lists" (signed);
* `EE_T.xml`: Estonian test trusted list (signed), with the Smart-ID DEMO CAs
  (TEST of SK ID Solutions EID-Q 2024E/R) and the SK DEMO TSA.

The signing certificate of the master list is `tools/trust/open-eid-test-lotl-signer.crt`.
They are test lists and carry no legal value.
