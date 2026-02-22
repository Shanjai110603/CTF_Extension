// Shannon Entropy Utility
// Used to distinguish random secrets (High Entropy) from regular text (Low Entropy)

export const calculateEntropy = (str) => {
    if (!str || str.length === 0) return 0;

    const set = {};
    str.split('').forEach(c => {
        set[c] ? set[c]++ : set[c] = 1;
    });

    const len = str.length;
    let H = 0;

    Object.keys(set).forEach(c => {
        const p = set[c] / len;
        H -= p * Math.log2(p);
    });

    return H;
};

// Heuristic: Strings with entropy > 4.5 are usually random keys
// Standard English text is usually ~2.5 - 3.5
// Base64 random strings are usually > 4.5
export const isHighEntropy = (str, threshold = 4.3) => {
    return calculateEntropy(str) > threshold;
};
