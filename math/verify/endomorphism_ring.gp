\\ SPDX-License-Identifier: Apache-2.0
\\ Public curve parameters only. Run with gp -fq -s 256M.
need(ok, label) = if(!ok, error(label));

\\ A prime-order witness pins down the unique multiple of q in Hasse's interval.
model(name, p, a, d, h, q, f, factors) = {
  my(t = p+1-h*q, D = t^2-4*p);
  need(isprime(p) && isprime(q) && D < 0 && q^2 > 16*p && t%p != 0, "inputs");
  my(A = Mod(2*(a+d),p)/(a-d), B = Mod(4,p)/(a-d));
  my(E = ellinit([0,A*B,0,B^2,0]), ys = ellordinate(E,1));
  need(#ys > 0, "missing witness");
  my(Q = ellmul(E,[1,ys[1]],h));
  need(Q != [0] && ellmul(E,Q,q) == [0], "order");
  need(#polrootsmod(elldivpol(E,2),p) == 1, "rational 2-torsion");

  \\ Verify the supplied factorization instead of rediscovering it.
  need(#Set(factors) == #factors && vecmin(apply(isprime,factors)) == 1, "factors");
  my(k = -prod(i=1,#factors,factors[i]), DK = if(k%4 == 1,k,4*k));
  need(D == f^2*DK, "Frobenius discriminant");
  print(name, ": f_pi=",f,", rational points of order two=1");
  return(E)
};

check47(E) = {
  my(p = E.p, t = p+1-ellcard(E));
  need(t == -1312817928350665189504845016634977633365276936, "Ed301 trace");
  need((t^2-4*p)%47 == 0 && Mod(t,47)/2 == 23, "eigenvalue");
  my(W = elldivpol(E,47), L = ellxn(E,23));
  need(poldegree(W) == 1104 && poldegree(gcd(W,deriv(W))) == 0, "division polynomial");
  need(poldegree(gcd(W,L[2])) == 0, "denominator");
  my(R = lift(Mod(x,W)^p * L[2] - L[1]));
  need(poldegree(R) == 1103 && poldegree(gcd(W,R)) == 23, "Frobenius test");
  print("Ed301: degree of remainder=",poldegree(R),", gcd degree=",poldegree(gcd(W,R)));
  print("Ed301: R(0)=",lift(polcoef(R,0)));
  my(F = factor(polmodular(47,0,E.j,'y)));
  need(apply(poldegree,F[,1])~ == [1,47] && F[,2]~ == [1,1], "modular polynomial");
  print("Ed301: modular polynomial degrees 1, 47");
  print("Ed301: minimum nonscalar endomorphism degree=",p-(t/2)^2)
};

\\ Alternative witness for the factor 47 on the quadratic twist.
twist23() = {
  my(p = 2^301-2^89+907, a = 247399^2, d = -301);
  my(A = Mod(2*(a+d),p)/(a-d), B = Mod(4,p)/(a-d));
  my(t = 1312817928350665189504845016634977633365276936);
  need(kronecker(2,p) == -1 && Mod(t,47)/2 == 24 && Mod(24,47)^23 == 1, "twist");
  my(u = 2, v = t);
  for(i = 2,23, [u,v] = [v,t*v-p*u]);
  my(N = p^23+1-v, F = Mod(1,p)*(x^23-2));
  need(N % 47^3 == 32*47^2 && polisirreducible(F), "extension");
  my(z = ffgen(F,'z), b = lift(2*A*B)*z^0, c = lift(4*B^2)*z^0);
  my(T = ellinit([0,b,0,c,0],z), P = [z,(z^3+b*z^2+c*z)^((p^23+1)/4)]);
  need(ellisoncurve(T,P), "twist point");
  my(Q = ellmul(T,P,N/47^2), R = ellmul(T,Q,47));
  need(R != [0] && ellmul(T,R,47) == [0], "order 2209");
  print("Ed301 twist over degree 23: cyclic 47-primary part of order 2209")
};

main() = {
  model("Ed25519", 2^255-19, -1, -121665/121666, 8,
        2^252+27742317777372353535851937790883648493, 2,
        [16451,8312956054562778877481,83326725728999296701078628838522133333655224556987]);
  my(E = model("Ed301", 2^301-2^89+907, 247399^2, -301, 4,
        1018517988167243043134222844204689080525734197161172607405736521898659399129740227070627621,
        94, [7,61,244969069,693122569,89585076862973243,6110502687360524853502567,41555204882429320261106321]));
  model("Ed448", 2^448-2^224-1, 1, -39081, 4,
        2^446-13818066809895115352007386748515426880336692474882178609894547503885, 2,
        [5,7,15041195721331390431432300003722835710980772495410359246993109171551790145621545430995362486502026757058902037026115456034470354492777]);
  check47(E);
  twist23();
  print("PASS: index 1 for all three curves")
};
iferr(main(), e, print(e); quit(1));
quit(0);
