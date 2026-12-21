package com.omniburp.fuzz;

import java.util.ArrayList;
import java.util.List;

/** Payload source configuration for a fuzz job. */
public class PayloadSpec {
    public String type = "DICTIONARY";      // DICTIONARY, BRUTE, EXPRESSION
    public List<String> wordlists = new ArrayList<>();
    public String custom = "";              // newline separated values
    public String charset = "0123456789";
    public int minLength = 1;
    public int maxLength = 3;
    public String expression = "";
}
