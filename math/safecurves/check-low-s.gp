\\ SPDX-License-Identifier: Apache-2.0
\\ Run from repository root with PARI/GP 2.17. See RIGIDITY.md.
decimal(s) = {
  my(v = Vecsmall(s), sign = 1);
  if(#v && v[1] == 45, sign = -1; v = v[2..#v]);
  if(!#v || vecmin(v) < 48 || vecmax(v) > 57, error("Invalid decimal"));
  sign * fromdigits(vector(#v, i, v[i] - 48))
};

\\ If #E = 4q with q prime, any nonzero [4]P has order q.
\\ N in the Hasse interval killing [4]P would then have to equal #E.
witness(E, N) = {
  for(x0 = 1, 64,
    my(ys = ellordinate(E, x0));
    if(#ys,
      my(Q = ellmul(E, [x0,ys[1]], 4));
      if(Q != [0], return(ellmul(E, Q, N) == [0]))
    )
  );
  return(0)
};

check() = {
  my(p = 2^301 - 2^89 + 907, ds = [-301, 89, 145]);
  if(!isprime(p) || p <= 324, error("Unexpected field"));
  my(rows = readstr("math/safecurves/evidence/low-s.csv"));
  if(#rows != 907 || rows[1] != "s,t_d_minus301,t_d89,t_d145", error("Unexpected CSV"));
  for(j = 1, #ds,
    my(d = ds[j], excluded = [0,0,0]);
    for(s = 1, 906,
      my(v = strsplit(rows[s+1], ","));
      if(#v != 4 || decimal(v[1]) != s, error("Unexpected row ", s));
      my(t = decimal(v[j+1]), N = p+1-t, Nt = p+1+t);
      if(t^2 > 4*p, error("Trace outside Hasse interval"));
      my(a = Mod(s^2,p), A = 2*(a+d)/(a-d), B = 4/(a-d));
      my(E = ellinit([0,A*B,0,B^2,0]));
      if(!witness(E, N), error("Witness failed: d=",d," s=",s));
      if(N%8 != 4 || Nt%8 != 4, excluded[1]++; next);
      if(isprime(N/4) && isprime(Nt/4), error("Unexpected prime pair: d=",d," s=",s));
      if(logint(N/4,2) != 299 || logint(Nt/4,2) < 298, excluded[2]++, excluded[3]++)
    );
    print("d=",d," exclusions at criteria 4, 5, 6: ",excluded)
  );
  print("PASS: no qualifying s in 1..906 in any of the three families")
};
iferr(check(), e, print(e); quit(1));
quit(0);
