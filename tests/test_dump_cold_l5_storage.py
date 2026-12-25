"""Storage, compatibility and bounded-cache checks for DUMP-COLD-LARGE-01-L5-STORAGE-01."""
from __future__ import annotations

import base64
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock
import zlib

try:
    import tkinter as _tkinter
except ImportError:
    _tkinter = types.ModuleType("tkinter")
    _tkinter.Tk = object
    for _name in ("ttk", "filedialog", "messagebox", "simpledialog"):
        _module = types.ModuleType(f"tkinter.{_name}")
        setattr(_tkinter, _name, _module)
        sys.modules[f"tkinter.{_name}"] = _module
    sys.modules["tkinter"] = _tkinter

import exporter_gui as gui
from dumpit_tool import cold_codec as legacy
from dumpit_tool import cold_codec_v2 as v2
from dumpit_tool import cold_context_v2 as context_v2
from dumpit_tool import cold_graph_v2 as graph_v2
from dumpit_tool import cold_structure_v2 as structure_v2
from dumpit_tool.cold_decoder_text import DECODER_TEXT


SOURCES = {
    "pkg/a.py": b"from pkg.b import helper\n\ndef run():\n    return helper()\n",
    "pkg/b.py": b"def helper():\n    return 17\n",
    "docs/readme.txt": b"Run the helper example.\r\nSecond line.\r\n",
}

_LEGACY_L5_ZLIB_B85 = (
    'c-rk<%Wq`aSs#g46i^l+Qjj7cs}^VocK3Nd8kES>u5>%?wmY_aGz}S*&eN_;`If0FciJ;Ff(XHi4ePMU0)Yf#0TSXbU=k$+g+~_b'
    'f><C{Be8%*B))U+t*TouSGlU}9#C7Yw(H(o=X~$)_nmvscXysXezJA{U~lIx`Q(dl{_N+!cl74BA3pu?;rD*|;nv~9zj*lFtq*tq'
    '`QQHillzbV{`-%<^5M6?`x76%@#!D`+(#eOLe}dvL$`MCH$JGn7cOh}&}QwqX<dZcy$@<<p?BK$wR^SqTTNTrthHn8hF<L+CY!bH'
    'sUcjzIf4k+L}}%%byyig7*j$?t%6`yMvc5uQgQ8twiYw0B^4;0wJ}5%Vcc%>eVC7G_^W-<aiP(l2#D$S+MVDV_Oh3#WbEb3cQ<SA'
    'HM2xkH=LXS16>%RcX<v&)LOyB+RGQ;eDo{d`To;4KivP}qr(q@`MaP0N+FCN{picPkB{E`{P+IxAO8ABhi`o2TmSS&Kls+K{pp|o'
    '{x5y@4fOV>zqX`6h{P3%c*>1p2wRDnAyjjsJyME`=!wzBQNop%!h2^xQY;9<t<s)G9DQWe4kW_me2H+iphST0LIyvmvi?)|yLaCB'
    '?VtR_XP4xhGhX2wvw#H#TYw*Im63rMr3eRsIM11kQaWLz7uJBKVCvFo7Zjn~!%rA+PSkwP=|Z+Jg|C`#yYAgiF#asu>AmRHDtwm1'
    'G+g^4OP0Pl92m~VW~W<_(lY%&LUz(S1&T4RNJUhH5-kr@IP9GdJUAUNA|gn{nbH;u1wLW~2~Gx$;VUHAfH}wrbL0@gxc2g9yzS-7'
    '&Avd+-#fW$?wnt)NfKfx2}*Q@dZ3Ym@jI!RqlyOUF~@{aXD|qd5@|it1Z!q+V3P7+8Pk#=4V=cv$%rV{=w@T0us0$KE=NRRkq1wR'
    '!cc{cXHo+@90g|((iRzpJR*!U42t7Xi@*@2%t*m4;fBZ&QLNGLMtmywz?EI<71-`8u#p?qMT>1Uv*#fAcIR?Mg_z8=F5eFwxGHOB'
    'X+qaNJ8y+v$U+y!sO=vdH+J`T>hIKd;AD8-^dWO$czJkn-tP2_ZNaf#=OS#@fX48m(e0VuMK`~$*T@eAUn@@*S4Y$8hU6&O$%Q#d'
    'LtbR>W$mwLaM`)(^qQtMxaiy@7n;Jz4MC5~Guv+UeH@(l>!y=6vy&uLpt5^$o|uO8Ga&xmIaXMa^Z6yD&#aN+!-TXC>-P^H?C<`1'
    'eW!8%VE^d&@ag^IqsGDh-m_8RcR|#ychLb6Euey_;xDeONWY+Kw(u)#-4MJPkvbib`nz*n?*EB=?U;Pm3!+BkOUC6p5?@^VdFUj%'
    '7YHwX!}#h2n(=e5#qL=`BF7Q1jtz`^!nt(FdZe92)N2K7IEDk2%A4pkvyp_rg}|7C?QmMvc0zrPkZ4VIlYatbbP8W}?JN!ydD=WV'
    '&CMX|nPwI`jV634yJ)pGYd)MOxue;NZx+H>2kE6`&)WW?m4w;?VhRpe`JrS007Yib5-FvxwL89<C2K*`Jn=U#Osg525Q;{>)d9N;'
    'jdE6Sg+|uSt)UZK`y^}jnqY||t}-Ql&D1AO`lMiUL1~k_yK$0vMXU|ps>pzOjJRV#N{Rr)cnnu#M595J5ov;Vak@SUUqYX2(oty;'
    'c)mfbf%j51&9f9+MhpT^7({6`xn}O9m|5yN|9Iy#w9X;$RV)QBY$<ofhPY9)A<1kw4}vo*Bn~k`;)uo>D>OnDOCkjVWuYLj&=Bq{'
    ');c;&BGoiT4aHDUi-iFqK9+W~2IfoM#EZ=3+PET=(1D?JF0!h9kj3qz_~xo+VdrLtRMto+XQCn2gKJ^0Y!D!5E-Cg<=uqkcgG$j5'
    '?Sw-CsvvEMcYxwB$Z|$BQMZsC)<F8~>_BE^2YY39urqXO*OMLW-0a{mAa4WC1fFHJ=GuxNJb)A>JTpjmVYJ2}Bp8!NNvf<M4m-yL'
    '9CT~c=bCi1xR<Yi_p7{orb*081XmfwN-1CjITk2$p@o7qqljBZFXJJ!;v;L$bGMvd=P<U$NPWv0V%!%-8Cz$8a?6F$)f!u8EWYI&'
    'FsZSTSkr1d(`$ELMX<?>_<k^~=o!bUdY*Q$HVuZAd=ydi24l)Ap?{5`W1N1wD*bjo{p*YnuR{Lo3<S3?e;)5)fv^tPQN$Ui7Gp~!'
    '1*J&ow2i?TVVSfV?8j&mxY9^4B0O?jf<Ie!iwcNMK=NbcGen39OgN`Nyo_2PT6rEQvX&weBlTV>9l?%-WGE`>oYc+*qckY(Htl~J'
    '`5;Xi2;~Af#X-c}7*8e8Mz~@SVH|PH67E%640c2q<*@S63t~AZv%}}us{YbkOx_(BWoDQ<PCDlNbSnYd?$&d<#4VKT(>SG?Np~9Z'
    'Px-2GUd@aZH>u75F<myGG7Ny{YkLO|cJFWRHJ)rAKWx19?6}@I+}?jsZ*1@HG>)D<e(PYbad5b^yAPMVP4o3=*FI}zCyn4w5<f6z'
    ';<|G8vVGAzX^&np&`nuB@$-8Q(4{w!CLvT9rKCksOQDs6bi}O2gmHuobJBUr6@s8At$@gFlf`puu2NFhorW_5r*`^Ju59h`ttZ=u'
    '$GgY72m5yuALY_@S=bcfE9&&IGo|cC&UIVORIH&HYgH@jaj^LG%Jj%4^+>1cQDM%pvc@tcsKeM`Mj6r`vXkTy6Caqe3^FnJEj7q6'
    'W|fJa1&t-wC{B%d%PNq}(jJ<pI=e2_4Hgt`Pjz%ub#ze|M9~6zH4NE+8KH`B4GBUaA`sP1OUAioPFU{~z6EW<pGaX1U-J^6$kb@R'
    'tm^P}R5u=X2h1%Re3$gr{PNJ^;U0iANUKC?9lRvSVWE)ZUOE74UL)lc2GnUeh3v+-g9FCG|5hs>B6cIV!L?f#XIajv4?WXt<qv)o'
    '>-fP}7U^5zc_<d<Cf4skRwtp?n5b^@A%mM(V`&U-6O`t#7M9W~(u|u0ozOBR6~)xu{9qS&FAwJ*p653`i$_D&2hqxhz19QJ27^uD'
    'v|I=4LuLb=t^=3NGLV%s*w81iW*GEBpyuVk9E(;48VS^50#k`lfc)URfY3rg9vEr`MFH_ap$XX_AUVw^FdlJ=(RIn|Soa!;E3BK%'
    'v2JHtt;KA6E#>!ZoAz32zW-~MZM_y?9MlIXb!41CDH4Ly$oqgGb3#~@5S5@%2_Zce<byZqsY}G7WRPDMkM@nSOs%ZF&y4!B%|CY9'
    'XH$G&4Q#AG!mni!<h2*f^n!7$)W?R`KuY#CQhJS)UL&Q=wfV$rr1TmoeQc4EeT|e}Bc<0!>2#~V&bH`+eu#x1kmA>fSi=-rM(*Cl'
    'W@wd<;uN=_%LUg7$%f8ZF<I4br_F7znj6oVd+KvOGv;o)ZaGi!YucTSFmDC5qybfEKv&&|DM^77Ra(Lelb+5Wk;S6qEH09n<doA_'
    'DM|t6dS-Dw)r^`&nyor}5gLoB@Cx(e1?TU>jky%q^-*B2LBZ{t#6tAks7<Vg0yc*NwhjtzEM!emP$b^l(?W?csyDy^AS`8-WDXf*'
    'zE$SnWEA&}gz&kdSUh%5iUN+zo7=8$ZoAOjw-Fp?&3zl@H$L~}Evox+&dfKb?5Q*36?n!g@q8;rw$jXG&dg+$neF<dZPz&SDrjSL'
    '<|5L*DlA+a8>Odr(aCNv&lmG8K!Lrk4U(BQXy;LIk=>pPq`ghk=DvN{Ifs%Ptxd<~?grP+{HsDb#q3pjdZ(|fK7^@9))~^aqVS@('
    'b>8mw(zfZX=VZZ^h6!34{W0J=w23we%#!yGX{@k1ky?&4R#;&e(nQ7<46dXf1N~^6{#8~Ps(h?6&X7htx#%!gC3uXbRTnENT&+6P'
    'bjI@4gzIv(+=54im*obS&cR@5_$nUACL7~n*=3Uo7t2<-L(0TNwR&w`EL-GO_*iy`>H5g)&g*iqQlVU7Wu<YZ^OMS|tJoo%c!Hg!'
    'YV8UeOVy1-n%D?bo<lvKh{MZNj#c890Ov!B<OJBhb{<&~qgPm2air-6RRY-SX7^>0{s=qELG|f5zS!k|6%%-piDjUAm4jtK?vN%r'
    'fmyE|saAx#6<$^xX}WPG_<3EHRzb@ZepVS~1~V^u*LMElOe=Z*D#MI0Gg%3wLSfM|U==b}Tx&=lu3gBu(`L(eLYA{o_BC9-E?Lz!'
    '%O;A9AX4c)%LJ}ATQ!7YA*tsWM-iQgj9J03vz8mg)7@+twToC29g)_WQso)(B6t)d<E)nKwa@CR*0<^qCC6B^N^e=LbhY2EAY3xR'
    'okTQXNu8%oP+*#)Kn<b_BSVO>)C(6hH%teLEi*c5ss*#Swy06qj>+8VYFp#*bvi!vQjg8zJe_<xW4fg`v*Z!|mayYB>>?zRIUDu*'
    '-G%rVja2q&Bumpc_qmQ`<;Sjkx@D3md>x`@NG$bVx>924z_`TLN7amGaddi@sEQs%pDKC-RI$Z+S0yS(sN&+vXY}S%WtT83%&s;o'
    'OsAWbT?<iUvHm}a$WgPB)6MECswP8V8e!qpy@h(K9vvUnw;%8BKWIEX{*r3!)!)hY5WY>WY*E?2?D*hOeSgrVa%S_%yerVKyW_$='
    'RLh9p|Ej*JuBunG^Sq*6>aB~8Ez$vXOlDZzR8!RDdZ2!c?5#rSn9$TsH9DQu*R=27{pP0Aac^-^e@8Hcp9=uOq0@lxbc?4M$sKeD'
    'Eg{K4Q&kw%H<K(}uaVafU_pGdFWN@=pk^M1axt~Si)MQM`m*0ixsh5L6q|{M=Sl_i&!M5fQ}3>hPuJ7IW1#&JUJmIR@;t!%6TzZ{'
    'wiT`Rkt)FJ3R0y?R|APa(F^4e<DgRJ1)@j=j*t!pNyDOJE(S@oW<qkKrHKML%eWKRaELI)L&2_{6agU|Mnrd1u7v#Q&&IF@u-HTe'
    'UM5Av*l2<sU}oy1vs7RNUPw4{JVZ{cqm&ZD6ovpM7z-#A^-A$za&3?IjeMS5u1v0D61y_z4NyOksv=AxNVU$95K_P|q%<HV?3j{_'
    'NFt<Sng}mba0$*MgN<MaNi4Vp8M8>ORK}^8gxP9?UG&=Tg>101eHb+A?`+>cZlvwteGA5o?Y9ozt~UgGwEI@2FrFfsRZ7G)6ii@W'
    'RmmY$4b7HGWuf9@1QTMRdK4x^%&aD!AaA(>Ym*VeGtn60j^iq|G%><)iK)md#2I_$?;q?R*WWqb%6p~XCBw(92c6o7HVRc4hlJoI'
    'mq=<YQijzyDuFDq))3<nSgA0^E6A%LPzp6II6*`fYmAdorPp61kL~O3$@T*XJCEy!kM`;f&}03marBkF-Q#-W=-}|UarETiU@!k#'
    '(XS8?)D$k*R?!jr>0!O#V0d+(bQdJVXKpRj(^4p;97xiGe<2&edp*SwGJilyaz%BN9-NB=5=8Q`Aan`BrrXVkAyiaKQF>j%pz4PV'
    'L91_1a6av$f|{QQig9|XpE#Vh8$nSI_8&at4DfU+AihM$wU*9XX<0PR3T={3b4P&uQH}DsObYYAOJ>KP*zTN}UR98}?2527;If~a'
    'N3saMgQqv#fADnsa2xC?@3~*i8iQsM=biS~iX9TemJ&s-7|R0HJ|M-%{(go=N__byjbdw00`mScGiOcLfb0b6+Z7E^`v=S0TGd0H'
    '5JRWvg_(L~l-nZ`8fa#xq0{UYd1!E1`uK84LZ6`iUW$^M%s0L1h4QQA-imbPMK=7H#+giI<2sVLj{4*dMOoXaAJ^|6gU{68-rcG1'
    '->>IMx{;(`f9K)$)1%|vx9hbj{XdS5x8DLE>$d^fKiDaHe-vFn9@U>6<%2wV`0OaZ;Qqs>`;U&QjX)+$|KqT0bI~ky3tNf?Z%m;~'
    'R9`ejMD_hb5_u`1)^NrEP9P#+@OA*$i6!Y6buJodsf=FhwB|)TLcmZUiG&zwo&-lT{aLeki%Z^zrEv~sly{CwKDl3Syj6d8u%Ev-'
    ';COp?zkZl&{oqOca67e1Y3%Jj-aSrwK54Zr_+QoQt~bE2`Agrcu_o2SrP=r2gM~Gth^542vJ9}{ko-3MSMFURg`!@T-Df6ja6Ro2'
    'ODkGax3B>k;<|!{gdVN7yrroGCDtH7b}oSZ5rQ#%R)|{Tf~ACchB${(H5hA{=aMMmz&bq2?O@P>XR2$OkB@7bkELq@c&TFj7(I&~'
    '&<zbzL+J)q6|iL}Fl{*CDv|677|_B3P_URlVJwAk8os88%0bqkm@HnSQR#=YEEJ!)!)&$4S2a_xv7t~DPpeY{p(rR|O>mqd;-O?E'
    '0Eid>PYG~}09ZoY+q6fPgK;=OhJaQOCP*s_-WD+m1EC}-r2ID~m=S0}%K~*yd#C!&)=vFNeLv;DXIl>rx1T(`TiJCuL=ZO&Wv_!t'
    ';o{7hynjHs&QMnSDK+;X*tv~<f9{QT*1G)F4P(2-r?_FVjT9U=d^>bEvUYC+VAS(4a>a%Z=OIhqzr2%V-pmU6%0ONLc^kjAvB%-R'
    'C#kwVJHG&$(t&dQU?Vrwjq+7N-Hozv-{^$2g81CDHY+o2gcs)~OUm2aC}a)S_reJPsLRa_+rEIy{D!>%+F>ZbNBJzx>>>~DcQy_>'
    '&6CuHtNd~oW;rv>Y{OjiPTMdDT=qQN`D!*^+)fIdY#kmP92ZtF`lhp?8T6M<)18Icrn16H0=Ul5kEE_<eM4EQVVQ#DE=9^55JEU%'
    'sVN#m+6G60Nv<aiBJjhsBg$IHPL3Kd$Gm_W7~Hzyc{$8rd4}{~9yGFIGk8f*<+93Kvie8y1eQmGF6{3Qc2uX=KCW#E2OP3eXc5F@'
    'b%{<uqOguCVKApkJ5P;MkWGUUR)oNzq+*~3gONZX3Qe(75;OvT6HjU3P5lV65}gcH3<L{S#RE8SPdq>vz<|s`9x_I&s3RqgFhDqv'
    'j)kX+abp3xK=#8JkRg<gfDv6FqF5ZsZ?4}oN?OZq>!I$_;@<EDgQ{91L+14|a;qE<P_PRt8AjLy4Z@-{3dl%YFr^Vo_m4r*nt>9d'
    'kb$HHGdpYDV`9bNb~8uOY4A$WcB6gQr$C1rZHGR9Ujoa@do{5TBO%g8n1c$&j08*cjA_d?k-<mJ6zE!NfgxtXgqTPX7^B>22XWQH'
    'KVEzJ@@0_<z67bDe)tCbe8Iet|NP8ni{E=+{g0>L_?JIC|AP-c^_Ly~^Z)gU&t(7lxsO_3_~6CwesS-ofAPuR{LY(y_h-m_>c{tg'
    '@4+9lFaP)F{^ag|e)(_z>Wjbd^qtR;AN=rt{ujERIj8'
)


_GRAPH4_L5_ZLIB_B85 = (
    'c-qZ+2|QG9+dqZ&P5aK2%Gx<+&YU?%$~qxJD56Yf8-_8%n6VYwR8&$)iPEZ#Qj)Znl!*2PNhvK9?WMy19+jWp^XvCM@AEwG`~SS>'
    '^T~A1xzBy>`+Hs2_xfJ<eQah<cQLkhcC?v@bPrGKVNmKe;fmeNBD+$3J7ZV7EW4}5MfP`|)OL58UUto4M$wh4o!_cyH}`xypTkNO'
    'axojiG4-C$31A~QrjQXQl$0o0j_G_(Agl0`F&tA)q(n?{j5sopD1=pTOku=`6XHiAJPh1JAcRLCIDs=1MZ-8rA}ESuIG?~-45j!Y'
    '0%CBSkMjryBPa?+xdfk!L8`lyh!vqC&~J!161<N~fd9#qa+($XdJz~*h(ac386g#+P>m8rqoU>-aRS6r)v!WX-#{>d5YUApA_#QB'
    'k+7tQ6BVB3U|4)@=7b`rdk(HeVDb|UX8Zu7re>P`bhilxrMIpht#MUbyyNz|n>)<*W-c2ySPhz`?f-8Ag7D!Eh%j6piK7rq@nMui'
    'xC9R&7zoFCn2140f~2_!4`=uo!_Xu^3S}{bN8tp+6~Q7#gmS5NM0osvjtCF`Zz2Nb{R4xW9jC5o9b%#ut<iPxzd3Ur%Ih$57-eA$'
    '2EG6en8Haui;y^u@Bkn*!$bKZKA*-&K7&yt@D!L!t8UXQj&OMlIN0`?Bltg`IrqQi3#zC<T)bd)x6W#6J8k1HuGtehAoEe|*fRqx'
    'QeT<uongC;!?C}x^7OTW{RZJ_x$7OI-f&OB=N)gYIj*~=Je=k-AjwW|s&?g@oRt}iKKqCsp$*4t?H*~Gf3}P4b8OPcykpBs3+9I('
    '%ggR|Vsw4;4IAO>h7a!tB)_rtDI0_}lDU^XCVrXn>3NmDWM01LZXcy|%>myh+CEPsv#XxG)R*)P@Ai%GcyH!=XukH-SGPpI4iO7`'
    '^N!u<$q^Z@-FK{a{wG9l=W43gDUGb*K{tAiu(eqj)O54w7<oa({!df3#p}!{%{}U$a>{L`SHQjpXx_s`u7>)T`{X*OqE+=Lnrmmd'
    'ot%?wm{{=s$>|3pAGY+1`@Y=f!Y6iq_1d-d6IM^%e<i+CXV+n!dXFbxPV2RO?ZO%Mk}Z1&t}5M9b|rj?Rey)wT~DiZ%eZtOy;~e%'
    'Fm3(X1?!SCO)vIa%Rco<&FJPfes@dU;u7J6uQ8VAYqbPx3<SQ(?v_c@LMDv}v|E*ByM1rJxNhHT!jDM?xN-DTCLNiVZ>i2Co)^Y;'
    '`Cw4!;xG7=Y@JeU#4_p0CvkhbC)T58!G|O7kMEwju_RB=Ocqubc(1t$|Nh+Q@rTf$J5g79Zmf2y|Dw@u*R|?uYNO^Fub5-)&|I-^'
    'O*(R6>WTZwx0ZTkqgT{Ns*OYUm5mEeQzn)=U4(irt=4;fq!N#D5^4qqQC;?%oSf-BD`|hDQ{=opU7z`RzhCX^CZC((Bf2wL=ASrI'
    '883^N;%xQZWKV6#jMXP@)mppf?Q2?nt|_v!@$s%h*18oBi#zA_VF)KaPe18CLRkzhznpZG2M?(pRq4L#zU%boEe9euA8#z}6EVW)'
    'nqt^J^R<!@+XI!|E3`Mg(2=ivv4GrWSH94?_g2DfHC4F8VMzIaxyL=%kFpyat$QoRE>JLk?%B+n-SoTm<s9EUHYaEM(!|M{pW^(x'
    'R6M1(Xr9LpuIr*5R4p9F``~f#*x+xsg^jsiDiuK+l}WUL`|Xxql}5@z?MMkV)YJy`sw`Nx-7T)vv}o7EWycykjyet4uGRa~`Vq^|'
    'lzlShhNo4nn-Ne64Tx=Bx%KqjWIc!C0PU&d*z2O~tN|f<bH|TMkVuHt!@pLK=X>838NZ77Z2utSxasHh2^w2u4zG%yw%8rR6T2PG'
    'eR<GZ<79zh%$u>C`FkVBt{<b`<<6U>fkF8dWTNBg0D})NvU_lgsQhBtpq!?>CZiR{CmNeBiFp<7S9f>GL91(dlc(-d4C)i{{QT#t'
    'mDiq6G(P%tW4L^<i}JkBBJa=HqijD(>+5U>OL`qWv$Rg)e@^yr?ygF;+S!SIj`=%W?GNPIk5ywGMXnR#hThuYa(IKQ-9bslQ76y+'
    'Hk%7~?(bpb36~k9TgAJ_-panE+>m-AY^!6<3Nx$vX?dfzFH4$Ry~<%{>9xnBx2Er`KA!se>#&2HA9pS*eZ<c#+5SG})|oBN8`B5#'
    '&7b8gI5Fozmh`NXM_7~mZS6PjFLNyd7gTH6w7$`3tT88qH_U6l4rw`%TXs9J*zyQ|gF{-l74AE7ILXY=NK<p%?m1p-X9wt<(kfUb'
    'H{LLP<*sZ^hmR?ygE!v3#lJnVsjhYXp)-$CA;%+Qzt_3MCF>+EPD<+X>XLk1cU?!V3!-5c(w$wo#aepP^Lxemo^khiw|nD)(VQc_'
    'nhLT8eq-t;AEO&qeAzzqiAPt>h?Z_ICI%X{`vcJ(Fyh&m5N29**lqjVb<x#H%jQOquG9UsL!VmDNee#^pBtW5I<rz*3H59qJlQv;'
    'VdM8=Ok<ag-qevq$g574H)7J$v@FByhh_S}XK!$JTW_)6GJY!iVz_DcosHu^S=b(<zAZ2H^=w!pw2iLy&W((96^%LaM9V&P?CRjP'
    'bd4^@LqEKSiN9rWlLn!+dbak^fLNDpr)NmckJ>&mE^F(MQC+;;>?Q1j8a>mV*ZW8c2OEXz@#Cgt?vqqXj=lOITbSW;R_Z@vXl3Ym'
    '?bpj+?^`@-V$<^Nqn|*ZuHW6Szp=D)^Y)bMN9Jz4l<fat7Bq3>i;y6xg^}l?Dh>9;&CTT>_vsHT(@^y3UsDo$?@r^Gqtm4mvSJR_'
    'ZI}2(O&Qp`;DkbKnz!eE;505eHw828U3oCG-gJJn&x6uEo4&XYTC_l|;q>9YTbz72u2$*FK%b!gJYo+XwAH3`&>Z&BG>0xpR0}u#'
    '=6B6>Zm?p|(s1v-+z-(i8Rf4}Ry+@|Tv4qNJgYP=MeoQ;E2qbDhu2%b-ka7h%#dv=8Pw{I$=9uhnblM4HEOSFidHPdf)Xy+`$p)k'
    'Tt5)&`eA}q(Tt+Z#l=Kl?WS*A)y1t2RadWnPf0aP4yT@6a@%2I_44vNuhH+KqfWV>@fh?aW74J(ncN9nJ4fYFn|F4{e2xZB8yn!V'
    '&(6zM6R{aiXga7f@lLa6G`=eis4+h`QnWC-YUER1*tyh(g&ufe#DmA<(#MCbxS-ibxv7pJyN=tYmue9%TdyTuAKO=>-$lmh(5`oW'
    '>;Tx`JLb~RrnI=7-}Wq6_E0vxX{P-tRwK{mtx1nBq3RFnoR>f8ee#ow;j$;u6=(E{UNv=TDdvo9_sKxOQTACe-m83c$K_e7AKW^Z'
    '`)TeSCQgI4nOANx?^CoM<sF`uwZ7D!hI>w}F06MnY_dJpa6oY)k;!+{uDG7jdHd6<%l#*4czJcb=b)=t@S(i%e0uMRYg&dSpZuKt'
    'k@mb`GBM8m)M1N&*o*!R#``1hVMhjAO-Md{SEJMQ;LtI<bQ9&7HC0pZFFku?{`>3&J*#A+rM04%@6B4m(R1!TZm50peDPqXJ*Bap'
    '`c8U=Ge5v;$`x_iohRJ&?53j(vZ8Kh6q)sWVwZMlp2z3VSWoasiw?HQ{{}wRKi%-+!`tG9%-c)1#Ah&DbM)dQ%p=D#?UQ$G@IxPR'
    'H${)vDlvV~18z3TfD;z)w3=~k_hr}pi$dq!%15PR?;w%;vr3>c(;d!cy5p{7?K0G!v@+{l^AxzCc>1&ZS6rT5nC3J$n^!k`p=men'
    'iIpGa(T)4`1=cx^Ies2vLtALWAoKB|XS-Ei-V=>|%bkxAW@k^8l@$axwyrc8lh&fX;=tt9?UtCLrKVOt?3O;i>$&T@V{h#I=xSRy'
    'w8vGfvh>Zh)KITuw?6f^4NogfDsf7M`^Hw+3PVy3Po^gwvO2jbRhKh%hPKO?izn~ZWvsY4%U|z}oEaJQ{Az7P-0PRw2~Uoki12B6'
    'aw;=<`fPSq++9ttF@p{idb{?zhfV7{CUL`F-V!yuth#GN*Qe|DFRk=6NgiKrcIil@&nG#a<y>DCI<2u$cBs}rrsZANg`FQp9QYjX'
    'CY`wFq(`S5xoP8`7P*=E3u(@&Q*%z$jPIVYV-9>t?Y8c?;*l1IGm6#9b%*5d#0noSCx_)fha>%LzA0L6<gd%nwU5F&off}w-0DBo'
    '_hy>$w8KXGh7Y%S{$kw&e^FXO>%~K@C5K|3-%HYZyw_q_tXaRAos};#xL+T7?jN{nPHIWEk7C!Rh9R(nILUlcOhHAeW1ZM?{+@#)'
    'UM<c#JXk$6`5|m|_2uQ>PczbbmUh3kBTCwW&MI0s`8wjVJ#)oo|E<&a-8qo}k;XH>rHy{6ecLq1{?$D9=Ticj&S|asIPPK1U_1LA'
    '*|SsMCTI3PK?t<&^c1gp_0Vf{NW$?!L$WsCkq)}~RZ?MF);j+Sw{(Pl|0TT5{noE|Zd$ILi%eXlXSlh@yO5LYxtV<bI4x;HbIXFS'
    'WeN9|_l;R`;8xx(^ONB_->*zLG`OTWvOXtheqwV~ZRqphQwt2t&81eC-n|>SwDoLcyKh8ks;PaSEl<4pUUz$_=MpUaYhl4%g?Fdd'
    'cZX8<W6!BS-D7kY_{Mr~Sp_uU^4XQ?+rMnSAF*?HUE&0tOXFr%F-_eE>BiaZ9j1Hc+tmu`4k*y=K&kVTDVLwWYkm1@q2cD~LA;`d'
    'uz9s!iR#{)Pviv`AFL9*zrUc|YK56u$dQmW+d7YOKcm#CRIkFEPFz^LYDL-lf!*szS!$)1o|uvP?Br0%tFdU-oQ-#D53j!QR1|(^'
    '^c8VTi>1%Q(nGbG=4bMgo8MYQpE`LuZPil-8<Id5`D!0nb|I<W#b{T~$^tXkx1XE6n{=gTC#6Mx;Go)In}H?E$0fz~JnWE|W5Df8'
    '9XP%xZG8NDck78aZGsB+W_am14z-EjeB1K^t}wD!?#RB=mo7ZoX?bSpJNKd&drNO-%~bT7Qss2gWBrY7lc*|j3^uxK`TF2S$hPXB'
    'GNnXLTW^0iz9~L%YkK(B+)3~5L_jklk5`BJ1kE}iaGvY_`eYFEvh|srGqEmb1VQx-&O&Ru!Cm!jy2V~_EpvU=?^uF-djE|4k2aQq'
    'eb0)$>olgNENmHnd9Y@+THn_AQQt?JHv7DQTA#ltf=%D;G3<K!Zn1v%T<Zb-6H?xo)%G2q*maC+@uqF#Zrn8(!cS@nj~x;Br8L9+'
    'tks_CWxbnwoj5cyyZdtCyu&l@9Qj5cKk?0iUX+pbfVA6Vc0Z=`>L)pHyKiIy-)Qt1GVGvrR^7R)TBYI_$~T@xKDVi4mn+?#dVj5#'
    'e^&wqPpVR>ir8wwJ+W=`%IFP&T_?m(TWlJfh^sH=G)@`U>)5~-%Y1GR)><&uZTWY*)5FS3m#-dC`lk8LsiMN3qShl{r(XM3vZnvS'
    '*Kf{q7mR(FS2BcMSkXPyqwj9Ei^Ofw2yc<$8QlRUSoWbClSW%J1NYXQq{KIkyW~K=!<?yQ9tF3;D;ln<^|-}kl!l+$m-;%|^y<xr'
    '52koD(@8n2K1WsV+cLE&K%7x9?OE;CXCKF$-v2VCe)6t2r&2=s&B&oWRqGPozcc=B{6e&6(W?t1m|d68<Q4ABkF!;NPHY_Qn|l<x'
    '{8I5KbrJmO{J881$&>vKp7HXY`>E_>+R%W(8Sd5xUtH<8?&9La#SXpjXQHTHXPeDyG=mbxj(yfi<GjaeSFZtmawCIIf4du>Y(B$@'
    'u$Y)ajLC61ziHB@dgWVom$BA?{NqKsb%(d#Gdgo}K**6Pomcpl80+rz*fS`=V2U=oamhA|mK8^H8(kXx<{Q>}T{=Bt$~B`?^d&SQ'
    'eaxU`L-Yz=+>YIxbicyBlB;WxTQ^Dli`F`cmG{bwrCYM<M@2PGn7Qjz=RsP>hV~E`M=gsVlB>0DSh=ff4~>0#R!2D(jSXD<&fI=_'
    'R5D^+{P*3b{0nxOEm)s+c=?MtoPJaNrk`ut;g*tXP8)Iz>ddemPc^Kr=~^^@XH3>?4BT?b{Amk!d+V}_KDR#AXTUvYrt-Y>`W^7Q'
    'Y+86B(pz0VGt*Pyhrcl1;IOl7h<_Ld)(e;%tKEDrr#T;*m|FFk<2};vZ1iTQ_x=^HW;s9q_Eh*O?73CdoEY^LU9uh9T`?Mz{Jgan'
    '9ICaJH&0HBUZ47n_{{R}cx`jI6tntVeHbRRCIL;YE0J~rC4Z}4fZxdHkHe#Pzvje^G+o?#On1AkZyS5f-1ut9J|8BS)wg~A)n8#c'
    'YHBl9P<co4k<#MI_=jrQGpEwkBulz*&AP|jQw~-v<irghCmLwA7aO-t$34rGwByYd&h6HF?wjqObT+mOa@tWkOE&9STG;qz`bulD'
    '+}rqB;gP%*y{tc4j%}J{H@9HO1TR~)y8T(&`A6O#^fZC<6S=w(tftq^l3PYSBK0pEZmqS6JKnT#NRB_-cZS8rNOSk>ykz(J_fyxV'
    'jWPH#^`Z4_RnxpR8_E;bD>jwtUQ4eJ-v8}Ta7E^|&jnL_o=tl06vE9LeK)#pQ#)2Sx~Zx01GZ{kZ>)UKN}M}-b#(N~8Ri4#S%*$}'
    'EEdxK{NdKY;c2<al?h99`dYNc`d0dfrGMX06}3$%iR-%5VW;?O;{lRB7Vvg)&Y8aU&zNWD)WSMl@Yh=Qbaa@jrGwnnqUq&Lbji-q'
    '?n>hNY5!)SY0E=9D{0aso&2CQ^L6?+#qmj+_U|OoJHB6c9)VupvFvo9ByrQS71ytO1&0^Q^wCYCeeCJ7xqX$I2Q9uGf0aHjIN<H@'
    'WqJ*o{r6Pt&i=e18&_t|a`oPY5dDKIKM&!A=9}@#CDQW^k%G<cm~+Jgjn3knCS6fZ20Y=W>q#f=VSaaSxVnV9C0P0;)SS4VH>5$i'
    '>%6IPVp*n|<VeM~nAaLNr}ZA2>HTCP)Uum;WF%NLe{+RlS$&P6?!f*6+gI|V*Y9sxcL@oGPkIXz0|$P%r+$5%*%@`+E>#8Xz`g=b'
    'Xwh5_rw$)hvhB&^ym|X~yEdG76cHSDXT--bHMM8!mWPF>?Y>zRzXa;5`6w)<e!!~Nq31njCkyKCYrVhB7{z~Sm@YfE@71N1bB2BI'
    'Jw9c&n(_JzYNhu&buPPZv3zpZ<9U%beuG{NtZTS@@?5b`dh5&`+8^^4-kWjyV2#H~ha&mVh>w@p3&H-Y?;ZEHXi2@ko~!wNS;d&w'
    '8n<gc3<`4Ul=L>?__jr}jy-LOJ}y!kKb@NHI=S)Dn$kB@`a9ka9alZsJj!a+l|hoxtLJ-3KfpKCCzge3%C6<DyYe<km}*{a65Yoj'
    'S*jE2oA%|L-MA4Amp2vWTz)>4tStDdrfcf7;5TcF97VWdjuL`k7W(nS$mo!Xa+YKQS(88R{pR4buS!al5=n;@Kw2hMu;B{hAX$h)'
    'EcFdB4(0ysV&H&IYHDW+mL9YmB!`v`y?tTD6CKQZ*g{kzHOg((`QbaBZmswNjIy@MzW`E|8TZ5iv)>AR*vi;3CDZ*jF1<M1cz5HJ'
    'u#qVJigM&zt!Uh~#ANY_mLa~QY~CyS?MvTiG^`&n`K*1n%!WYIS7GF&Esg8H&z@iq+%vuW!P`8^2yuDoh#EuLd;Qk<g~Jywk7}@4'
    'l6&ytrkfXH_ntp7&1kMm#ega6^a8!1hc6T7Z1G>N-b?-D-Uanhi)U46OwqDU*wv-pet7Dtnu;c!gLkYy1YfUC*kD-Qs&i(6`s?C*'
    'k)BPP2Xx!sySGt<i@-hCe)|}^n>!7ky~rPDpXEB`#ioTb3|H<op5Pnb=%ClTxo?k^mvrCj%QAwmG-nI3#=Oh5?=Q0DW#l%eIp%8B'
    '`Wr8|<7NSHORl;T)Wi))C_GmEC3JOZH;&eaF<Fa?7L<QoJ7lWSfivN08xkFQFM)d6G}h$y82k8^d_%IJdxq8Zg*rNYYZ`i;Ofs34'
    'Is5Bs-&39Rt2|JPNa6MjP1gw(3*O9MSD0!xx&HDHjm)0W%hfN8O<mh_xX$3Bof2!0!P5LUT?LD4MCFQ)B^!P6(x&%|-t%SU=(5K6'
    'x#8q{xcknFv3-mmD%Mb|628A*5H&6_*5vry^ptA7qC@4$y0<qNtg?J)Fg@oCx?#s-<aOZ3n<;^QcFEaMYFUnHx$P6&1tz%T`~ZDU'
    '#VL<D-*s06UU~Gz`gX$o{gYa}v_4S5L3dBQ4^JyydwyDh1)xE;OuTaDu4l9Sjm~ef7+z?=4qY$qTHdg%%HGkaDJ;)wa(MQ=QNGXK'
    'K7zaG6lRR=(eh2*pzi$gIliG(*Y}fG=hJVt3CjC^>0%Lkq?Pkzuku9qXU^oQ0oPs@INF>KIKIiYhOPVJ*cf2%7@yg{z`%2C3BI65'
    'L(E|`qGwI6U5($9FRrz>yOk7`u5BHvAJ%2Ifp&^?z!LM1+ol%iO?wkI!8m`mx5><4PJ`JOo1G7yZOR#`)tKb&QK)fQ8KZB^_w_y~'
    'ZC%}TeA}k?Yf_p6%OhQg6gQC<tTZcDIB4}4mV3|XTGZ<!7TOK-zG#)qf3$G^uP76Om}A3LI|GzbEMZu=FqD;th-Fd`Yg`k^L=~pA'
    'EHFsIDp)BS0wSN|DzJ98b+Y#o*a#g3p7z$3jzV{52Z58D(Amjxc3XSU2kG0k-@u4fK};)z3RWHno`!iwoVHi8jPU2ifJ7`+F$!)3'
    'f;(JHlM+dU@K+O&Skksd(D7anDOZR|$*+5m5$7jU2<0p-lQXLJ-1cpUUp++qF|I%6EE3B@6snz`Ka&=igM@6m5ftD%kunL2P+eiA'
    'z6w8%DMDa>Y@1*x)^Xp2Vnql_;(VIn5+sgLd;-QvoF*ZdPjd;HC20hQ83^LR5X6UBln_BImj{Vxlwd_LPH?~|888Wz9RkHF8$c#R'
    'n+<&BWRRb*{Y4Okpgb<jBVd%k5gtP`FrSZzxDXFV86E^P2+KoQiemW?N%0s2Wk?92Nj?V72oXuQ%_o$VfUX>QsuN&?e+o+*my3Qw'
    '<?vqt``fliM<@|q2PhE~>HsCq1!+UXB^fS-kQe}sL}-FyaE6PC_!PrKc>rJr#bJa;G7JV2D8<4oB@#g*K1L&`3QCC#IE6wMz)FRI'
    '08`a$-P~OTmecK>Y=r_(OKW$biZFh;FD$gQa-Jm+VyJ_?6{p>;LVg1bEBcYxkRLy)S(CqJ{kv?({R5%@Bw_vnj;q?aZQr^h+IHF6'
    'fx{U-ijX{%K=~~25*+6<Gz~C>C?1z!xe&xsFwM{i7!|@WA`-?Bmf<5PiZH;p85M9Lv>zKtg3fGyZAcqC^1!c?yTH@k*xt!T;5kt>'
    'rJpe-mWBdhAd^RQa8U3IsfNPiLwth3R6ENAEW*Jk5Q-uZl7TSLk|cpeF#_Pp<uW{+kBcA*CSX|QQL0@+RkZ#xor|R{pq%LfR|iLd'
    '5SUTmCUl$OXzwl%x;eYL3*B6togINar@N@^I;(AX3b~S2DCMm1cN0R5fiujscAx1gn27wj^{-g~S7Kob!$cHC6Fi0skuZ-!Fjj;@'
    'A|8Y>JkSnC`49o2VB9cCkpvf}_zZ;*B*FqLfo@Up-funVPcG3hDloi*ad`;0gK;4)Bm$_?5Eo_n41qH&4?-Cb=Bg8%&m$p{hrui@'
    'Vz~s0a#<V&4nP9}qWF9mr)ZUN+X6xy`6sGxL*z#o04)BNg+wxWAgSmGV;gcm$f<pfq?D9I{JDR`1U7;Hno69U-G#O@EnO{vV+m~j'
    'A$5SXAq!N|dXQY^&(aFe(~ndj1ta^BF#aJGaDQI;qp6&gkg7AGN<N0DdR65RRUQIUjF6InVp<4NR1m44{n}E=uZ!ZqAemh8r%Q5H'
    '#L8JI&9+_r(E#*>s1lkVD;Fz%B%}6bs?(@HhVW}ZAu@^b=ecS$Qbx>>3ijut;ASYxw6#=9|2S3k^VfX#dmH^4?jKNcYy|ECYj+Sl'
    'f?4)90w-%hTc#GO&=+{xS<ZBGx1S{dkBS)(#$rW82e!1d0>S3!Y}=ORot$k1LQ5wbAuyP&K<FTt?bg<bi`{Iuwg%RAGo2jVR6YH&'
    '-CrF4pC$;%^miA3(4vILnnEB65F!<ws8|c4VGM`(JcduhESDi5oW^04<^rxmxFAW;-~vg3zmzIiL@<s13%Tl_4TWL|jAk${1LBVm'
    'p*#e^NS37uh+$X=;o@Kzd<p@B!&z4K`3%D{Bnj9SLPdNOFh)m4hoC=#9tA|$@jDa>f*~#+LwVppSy)73D4#+xz}^IpN5d2Yf!FZ?'
    'Nl|<f!vI4;43FiKEXgMz45r#r;h(d8V4JssdXDjBLxe%ViBx{o7LiT@p_O2^GqAFX?=9_}1g>p1cXkoDTDsdiI|&`_r`x-$tn4e1'
    'Q6Ty{#@xTwLHm=!Uoj06NXN@Ro&MKXLm<m@Ayk#0NU0Ra!#{>E1Ap4W3<Ts4Ge!L%iobfG1U2Pi6v^TQ+4eOLN%K(#h&763C|rcH'
    'fIuN04fvH0_#T277_<iXi%3Aa2%lsbx&w7fcp_5(GM5G3hCwtAG6Km1S&hplaRLEqj9@7mp-~EmG+gx^5e<9<r(v8CF&IJtdjHYe'
    'PdDJ99o&EmQcDLnKp~VQ2p%P3S-yycQQ+w)N{hG*PBXylD25{l%@RDE;sFIjfo#rz7vdyLBYc*Rw7G#ysqmHkZCsN7cjA)#KN6Q1'
    '5AG0`2-49Y5Y5GTI14T!6pi5oigOvDYY?tVmZB7dU_1sGfhQsn7-M-r3ZWvBBrpu;aWSC8R0jE(!8oQse6Sro|KAqlzX#_(X1%|4'
    'QVj2i2@UK|V;GGxEEi*7fGGl869H8U#08p@q<|L1xirBC+KE7csG|8m`(a!N173{$aME@VRH^SDaQSV4`g^(RV(IE`ui_hljj@fu'
    'Mc|}LeY1^iT`gVgCZe3bWYqt4Is31OQP5aQ16=?R5RsA)06`cjmx9PuWn~3mI$DPfRpo1%)saah5tDRCD&)tRNQac_sF+cQk+C5<'
    'Qkg;rD5y~OPc3v9Hi(s~o{un5VJ?>b7~fA8@1XB=7U($gz#kV?bsZR_1Y=TN__=<d)8?l-A<CdOIi&NmaMzKus)fQ(QexEMO*(9N'
    '5Ghp|&q(J7)}XzD^#$4~!bpdbDM2$vhf;#EgRX!yYI}=Vs%&F+6CG!{*jEh1<<Eyhz*_=Iu~dgtD*R-i6VNP_HJKy*$LjX4fFs7P'
    '&d%;XYM37%90I+hlqx#9!Ox@vBj|tSD*wSs0?O}D#qo)b3keADGf+$*psdG1(N1G13s@AeDaIu*Q0NjMv(q>OF$jcmxvC_Oi%1ki'
    '9f86SDE!-sxORv8pH}8SyJ=sZ0n-4M1@`~bicQ;FNlL<YXa=0|AJ=x^zsUGDB}~hFRYeLT42cM&WGczd`yX4v;UOI=ESUGFB^-$6'
    'fou<nFcJcFGz<WyNiLU<W1z~y2!bMM7{)PzCV=Q-2@L$hMKs79G@p;NkZN&SHS=Et@*l1=bsQ#wb>vwXyb25pVMs18I}4H*53ngr'
    'g2W>N69CDECqe)Rt0W*O{|FjFc_=~h5rid0Jih41@(5rUnf!lSA)%%;%qMV?2VM)j8b}y|!a#9M!Z<(`B|#mH0bv8Ptm@<9whp;C'
    'g&{Od(<lZm(j9d&fp+{{o7b^8rVteHG0jDRx`KHypQ~Cif(h_{E&>7R#h?VH8am3*D8Wa0z<4;!Whp+(V^r$p?^ZtkvQY5<H*d80'
    '|9>smet(z(=qUsd@nC>Ek77|Cg8(DYV6MO+D3Fi|93%NO3KSY2XGjrEpp*z<fqgL;=8`DTDZkeZzdc~n|5;OGSO=MbKtxAV18D*C'
    'R1l#gf*?S1fvDtC7>^)8DFm2PRVU#ntkUB^*ui{;W>J>mars=JoG}99L`D7BL^7TV@_@iq4IJWOYHf$c;2*!yUyY20x~gw8ZraJ?'
    '*bm;?Iqi(rcl9L>!wa8uZ|v$f{7QlM(~1(UW%DX?^es&@opdjIcsEoY*I88(l;?D8#DxC`Qx<!8'
)


def _graph4_archive() -> bytes:
    return zlib.decompress(base64.b85decode(_GRAPH4_L5_ZLIB_B85))

def _legacy_archive() -> bytes:
    return zlib.decompress(base64.b85decode(_LEGACY_L5_ZLIB_B85))


def _normalized(value):
    """Remove only physical/version and cursor fields, retaining logical results."""
    volatile = {
        "request_id", "next_cursor", "output_bytes", "decoder", "storage_model",
        "archive_id",
    }
    if isinstance(value, dict):
        result = {key: _normalized(item) for key, item in value.items() if key not in volatile}
        if isinstance(value.get("output"), dict):
            result["output"].pop("bytes", None)
        return result
    if isinstance(value, list):
        return [_normalized(item) for item in value]
    return value


def _compressed_page_count(reader: v2.Reader, ref: dict | None, kind: str) -> int:
    if ref is None:
        return 0
    stored = reader.read_at(ref["offset"], ref["length"])
    count = int(stored.startswith(v2.PAGE_ENVELOPE_MAGIC))
    page = reader._page(ref, kind)
    if page["type"] == "branch":
        count += sum(_compressed_page_count(reader, child, kind) for child in page["children"])
    return count


class ColdL5StorageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)

    def _export(self, name: str, sources=SOURCES, level: str = "L5") -> bytes:
        target = self.base / name
        gui._write_cold_dump_atomic(target, sources, cold_level=level)
        return target.read_bytes()

    def test_compact_physical_records_and_deterministic_verification(self):
        first = self._export("first.cold")
        second = self._export("second.cold")
        self.assertEqual(first, second)
        reader = v2.Reader(io.BytesIO(first))
        self.assertEqual(reader.root["decoder_min"], "0.10.0")
        context = context_v2.ContextReader(reader)
        graph = graph_v2.GraphReader(reader)
        self.assertEqual(context.descriptor["schema"], context_v2.SCHEMA)
        self.assertEqual(graph.descriptor["schema"], graph_v2.SCHEMA)

        postings = list(reader._iter_tree(context.descriptor["postings_index"], context.postings_kind))
        self.assertTrue(postings)
        self.assertTrue(all(value is None for _, value in postings))
        lines = list(reader._iter_tree(context.descriptor["line_index"], context.lines_kind))
        self.assertTrue(lines)
        self.assertTrue(all(isinstance(value, list) and len(value) == 3 for _, value in lines))
        terms = list(reader._iter_tree(context.descriptor["terms_index"], context.terms_kind))
        self.assertTrue(terms)
        self.assertTrue(all(set(value) == {"postings", "field_postings"} for _, value in terms))
        coverage = list(reader._iter_tree(context.descriptor["coverage_index"], context.coverage_kind))
        self.assertTrue(all(not {"path", "size", "sha256"}.intersection(value) for _, value in coverage))

        outgoing = list(reader._iter_tree(graph.descriptor["outgoing_index"], graph.outgoing_kind))
        incoming = list(reader._iter_tree(graph.descriptor["incoming_index"], graph.incoming_kind))
        self.assertTrue(outgoing)
        self.assertEqual(len(outgoing), len(incoming))
        self.assertTrue(all(set(value) == graph_v2.EDGE_STORED_FIELDS for _, value in outgoing))
        outgoing_keys = {key for key, _ in outgoing}
        self.assertTrue(all(set(value) == graph_v2.EDGE_STORED_FIELDS for _, value in incoming))
        for key, value in incoming:
            record = graph._validate_edge(value, key, "incoming")
            outgoing_key = graph_v2._edge_key(record["source_partition"], record["id"])
            self.assertIn(outgoing_key, outgoing_keys)
            self.assertEqual(value, {field: record[field] for field in graph_v2.EDGE_STORED_FIELDS})

        compressed = 0
        for descriptor, kind in (
            (context.descriptor["postings_index"], context.postings_kind),
            (context.descriptor["line_index"], context.lines_kind),
            (context.descriptor["terms_index"], context.terms_kind),
            (graph.descriptor["outgoing_index"], graph.outgoing_kind),
            (graph.descriptor["incoming_index"], graph.incoming_kind),
        ):
            compressed += _compressed_page_count(reader, descriptor, kind)
        self.assertGreater(compressed, 0)
        verified = reader.verify()
        self.assertEqual(verified["integrity"], "VERIFIED")
        self.assertEqual(verified["verification"], "full")
        self.assertEqual(verified["context"]["postings"], len(postings))
        self.assertEqual(verified["graph"]["relations"], len(outgoing))
        self.assertEqual(legacy.decode_cold(io.BytesIO(first)), SOURCES)

    def test_embedded_previous_l5_and_new_l5_have_equivalent_public_results(self):
        previous = _legacy_archive()
        self.assertEqual(hashlib.sha256(previous).hexdigest(),
                         "0200482fcbda2b500b7bbca6537bb86252bc06989915c383351759abd9e36488")
        current = self._export("current.cold")
        old_reader = v2.Reader(io.BytesIO(previous))
        new_reader = v2.Reader(io.BytesIO(current))
        self.assertEqual(old_reader.root["decoder_min"], "0.8.0")
        self.assertEqual(old_reader.root["graph_index"]["schema"], graph_v2.LEGACY_SCHEMA)
        self.assertEqual(old_reader.root["context_index"]["schema"], context_v2.LEGACY_SCHEMA)
        old_verify = old_reader.verify()
        new_verify = new_reader.verify()
        for key in ("format", "verification", "files", "segments", "source_bytes", "integrity", "authenticity"):
            self.assertEqual(old_verify[key], new_verify[key], key)
        self.assertEqual(old_verify["structure"], new_verify["structure"])
        for section in ("graph", "context"):
            old_section = {key: value for key, value in old_verify[section].items() if key != "schema"}
            new_section = {key: value for key, value in new_verify[section].items() if key != "schema"}
            self.assertEqual(old_section, new_section, section)

        for path in sorted(SOURCES):
            for direction in ("outbound", "inbound"):
                with self.subTest(path=path, direction=direction):
                    old_result = legacy.dependencies_cold(
                        io.BytesIO(previous), path, direction=direction,
                        limit=1000, output_bytes=1_000_000,
                    )
                    new_result = legacy.dependencies_cold(
                        io.BytesIO(current), path, direction=direction,
                        limit=1000, output_bytes=1_000_000,
                    )
                    self.assertFalse(old_result["truncated"] or old_result["has_more"])
                    self.assertEqual(_normalized(old_result), _normalized(new_result))

        operations = (
            lambda raw: legacy.grep_cold(io.BytesIO(raw), "helper", limit=1000, output_bytes=1_000_000),
            lambda raw: legacy.grep_count_cold(io.BytesIO(raw), "helper"),
            lambda raw: legacy.extract_lines_cold(io.BytesIO(raw), "pkg/a.py", 1, 4),
            lambda raw: legacy.structure_cold(io.BytesIO(raw), "pkg/a.py"),
            lambda raw: legacy.symbols_cold(io.BytesIO(raw), "helper"),
        )
        for operation in operations:
            self.assertEqual(_normalized(operation(previous)), _normalized(operation(current)))

    def test_graph4_archive_remains_readable_and_equivalent(self):
        reference = _graph4_archive()
        self.assertEqual(hashlib.sha256(reference).hexdigest(),
                         "dba5c46c8dee9371b959deca822c8c7fe478410f85063559b4f8d2641502ce7e")
        current = self._export("current-graph5.cold")
        old_reader = v2.Reader(io.BytesIO(reference))
        new_reader = v2.Reader(io.BytesIO(current))
        self.assertEqual(old_reader.root["decoder_min"], "0.9.0")
        self.assertEqual(old_reader.root["graph_index"]["schema"], graph_v2.REFERENCE_SCHEMA)
        self.assertEqual(old_reader.root["context_index"]["schema"], context_v2.SCHEMA)
        self.assertEqual(new_reader.root["decoder_min"], "0.10.0")
        self.assertEqual(old_reader.verify()["integrity"], "VERIFIED")
        self.assertEqual(new_reader.verify()["integrity"], "VERIFIED")
        operations = (
            lambda raw: legacy.dependencies_cold(io.BytesIO(raw), "pkg/a.py", direction="outbound", limit=1000, output_bytes=1_000_000),
            lambda raw: legacy.dependencies_cold(io.BytesIO(raw), "pkg/a.py", direction="inbound", limit=1000, output_bytes=1_000_000),
            lambda raw: legacy.references_cold(io.BytesIO(raw), "helper", limit=1000, output_bytes=1_000_000),
            lambda raw: legacy.impact_cold(io.BytesIO(raw), "helper", direction="both", depth=1, limit=1000, output_bytes=1_000_000),
            lambda raw: legacy.grep_cold(io.BytesIO(raw), "helper", limit=1000, output_bytes=1_000_000),
            lambda raw: legacy.grep_count_cold(io.BytesIO(raw), "helper"),
            lambda raw: legacy.extract_lines_cold(io.BytesIO(raw), "pkg/a.py", 1, 4),
            lambda raw: legacy.structure_cold(io.BytesIO(raw), "pkg/a.py"),
            lambda raw: legacy.symbols_cold(io.BytesIO(raw), "helper"),
            lambda raw: legacy.context_cold(io.BytesIO(raw), "helper dependencies", direction="both", depth=1, context_lines=1, max_candidates=3, limit=10, output_bytes=1_000_000),
        )
        for operation in operations:
            self.assertEqual(_normalized(operation(reference)), _normalized(operation(current)))
    def test_standalone_decoder_reads_previous_and_compact_archives(self):
        decoder = self.base / "decoder.txt"
        decoder.write_text(DECODER_TEXT, encoding="utf-8")
        previous = self.base / "previous.cold"
        previous.write_bytes(_legacy_archive())
        current = self.base / "current.cold"
        current.write_bytes(self._export("current-source.cold"))
        graph4 = self.base / "graph4.cold"
        graph4.write_bytes(_graph4_archive())
        for archive, version in ((previous, "0.8.0"), (graph4, "0.9.0"), (current, "0.10.0")):
            with self.subTest(archive=archive.name):
                for operation in ("info", "verify"):
                    result = subprocess.run(
                        [sys.executable, str(decoder), operation, str(archive)],
                        capture_output=True, timeout=60,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    payload = json.loads(result.stdout)
                    if operation == "info":
                        self.assertEqual(payload["header"]["decoder_min"], version)
                    else:
                        self.assertEqual(payload["integrity"], "VERIFIED")
                result = subprocess.run(
                    [sys.executable, str(decoder), "grep", str(archive), "helper"],
                    capture_output=True, timeout=60,
                )
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual(json.loads(result.stdout)["returned"], 4)

    def test_metadata_envelope_and_stored_page_tampering_fail_closed(self):
        raw = json.dumps({
            "kind": "x", "type": "leaf",
            "entries": [
                {"key": f"{index:03d}", "value": {"text": "repeated metadata " * 4}}
                for index in range(100)
            ],
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")
        packed = v2._encode_metadata_page(raw)
        self.assertTrue(packed.startswith(v2.PAGE_ENVELOPE_MAGIC))
        self.assertEqual(v2._decode_metadata_page(packed), raw)
        incompressible = b"".join(
            hashlib.sha256(str(index).encode("ascii")).digest() for index in range(128)
        )
        self.assertEqual(v2._encode_metadata_page(incompressible), incompressible)
        for mutated in (
            packed[:-1] + bytes((packed[-1] ^ 1,)),
            packed[:v2.PAGE_ENVELOPE.size],
            packed + b"trailer",
        ):
            with self.subTest(mutated_length=len(mutated)):
                with self.assertRaises(v2.Cold2Error):
                    v2._decode_metadata_page(mutated)

        archive = bytearray(self._export("tamper.cold"))
        reader = v2.Reader(io.BytesIO(archive))
        context = context_v2.ContextReader(reader)
        ref = context.descriptor["terms_index"]
        stored = reader.read_at(ref["offset"], ref["length"])
        self.assertTrue(stored.startswith(v2.PAGE_ENVELOPE_MAGIC))
        archive[ref["offset"] + ref["length"] - 1] ^= 1
        with self.assertRaises(v2.Cold2Error):
            context_v2.ContextReader(v2.Reader(io.BytesIO(archive))).term("helper")

    def test_temporary_spool_does_not_serialize_derived_posting_and_line_json(self):
        with structure_v2.build_structure_spool(SOURCES) as structure:
            with context_v2.build_context_spool(SOURCES, structure, None) as context:
                posting_columns = [row[1] for row in context._connection.execute(
                    "PRAGMA table_info(postings)",
                )]
                line_columns = [row[1] for row in context._connection.execute(
                    "PRAGMA table_info(lines)",
                )]
                self.assertEqual(posting_columns, ["key", "term", "field", "path", "locator"])
                self.assertEqual(line_columns, [
                    "key", "path", "line", "byte_start", "content_end", "byte_end",
                ])

    def test_source_segment_cache_is_single_entry_and_descriptor_bound(self):
        data = b"alpha beta gamma delta\n" * 8
        with mock.patch.object(v2, "CHUNK_BYTES", 16):
            stream = io.BytesIO()
            v2.write_cold2({"sample.txt": data}, stream, method="zlib")
            reader = v2.Reader(stream)
            original = v2._decompress
            with mock.patch.object(v2, "_decompress", wraps=original) as decompress:
                self.assertEqual(b"".join(reader.iter_range("sample.txt", 0, 4)), data[:4])
                self.assertEqual(b"".join(reader.iter_range("sample.txt", 4, 4)), data[4:8])
                self.assertEqual(decompress.call_count, 1)
                self.assertIsNotNone(reader._chunk_cache_key)
                self.assertLessEqual(len(reader._chunk_cache_value), 16)
                self.assertEqual(b"".join(reader.iter_range("sample.txt", 20, 4)), data[20:24])
                self.assertEqual(decompress.call_count, 2)
                self.assertLessEqual(len(reader._chunk_cache_value), 16)

    def test_file_and_range_segment_caches_are_bounded_and_descriptor_bound(self):
        sources = {
            "a.txt": b"abcdefghijklmnopqrstuvwxyz0123456789\n" * 3,
            "b.txt": b"second file\n" * 5,
        }
        with mock.patch.object(v2, "CHUNK_BYTES", 16):
            stream = io.BytesIO()
            v2.write_cold2(sources, stream, method="zlib")
            reader = v2.Reader(stream)
            with mock.patch.object(reader, "_find", wraps=reader._find) as find, \
                    mock.patch.object(v2, "_path", wraps=v2._path) as normalize:
                first = reader.file("a.txt")
                second = reader.file("a.txt")
                self.assertIs(first, second)
                self.assertEqual(find.call_count, 1)
                self.assertEqual(normalize.call_count, 1)
            self.assertIsNot(reader.file("b.txt"), first)
            with mock.patch.object(reader, "_segments", wraps=reader._segments) as segments:
                self.assertEqual(b"".join(reader.iter_range("a.txt", 2, 4)), sources["a.txt"][2:6])
                self.assertEqual(b"".join(reader.iter_range("a.txt", 2, 4)), sources["a.txt"][2:6])
                self.assertEqual(b"".join(reader.iter_range("a.txt", 4, 4)), sources["a.txt"][4:8])
                self.assertEqual(segments.call_count, 1)
                self.assertEqual(b"".join(reader.iter_range("a.txt", 14, 6)), sources["a.txt"][14:20])
                self.assertEqual(segments.call_count, 2)
                self.assertEqual(b"".join(reader.iter_range("a.txt", 16, 4)), sources["a.txt"][16:20])
                self.assertEqual(segments.call_count, 2)
            self.assertIs(reader._segment_cache_desc, reader._file_cache_value)
            self.assertIsInstance(reader._segment_cache_value, dict)
            self.assertEqual(reader.verify()["integrity"], "VERIFIED")

    def test_graph_node_cache_is_bounded_and_avoids_duplicate_validation(self):
        reader = v2.Reader(io.BytesIO(self._export("node-cache.cold")))
        graph = graph_v2.GraphReader(reader)
        identifiers = [
            key for key, _value in reader._iter_tree(
                graph.descriptor["node_index"], graph.node_kind,
            )
        ]
        self.assertGreaterEqual(len(identifiers), 3)
        with mock.patch.object(reader, "_find", wraps=reader._find) as find:
            first = graph._node(identifiers[0])
            calls = find.call_count
            second = graph._node(identifiers[0])
            self.assertIs(first, second)
            self.assertEqual(find.call_count, calls)
        with mock.patch.object(graph_v2, "MAX_NODE_CACHE_ENTRIES", 2):
            for identifier in identifiers:
                graph._node(identifier)
            self.assertLessEqual(len(graph._node_cache), 2)
            self.assertLessEqual(graph._node_cache_bytes, graph_v2.MAX_NODE_CACHE_BYTES)
        uncached = graph_v2.GraphReader(reader)
        with mock.patch.object(graph_v2, "MAX_NODE_CACHE_BYTES", 1):
            uncached._node(identifiers[0])
            self.assertEqual(len(uncached._node_cache), 0)
            self.assertEqual(uncached._node_cache_bytes, 0)

    def test_previous_and_compact_cursor_pages_are_lossless_and_equivalent(self):
        previous = _legacy_archive()
        current = self._export("pagination-current.cold")
        operations = (
            ("grep", legacy.grep_cold, ("helper",), "matches", {}),
            ("grep_count", legacy.grep_count_cold, ("helper",), "files", {}),
            ("extract_lines", legacy.extract_lines_cold, ("pkg/a.py", 1, 4), "lines", {}),
            ("context", legacy.context_cold, ("helper",), "items", {"max_candidates": 10}),
        )
        for name, operation, arguments, record_key, extra in operations:
            with self.subTest(operation=name):
                collected = []
                for raw in (previous, current):
                    cursor = None
                    pages = []
                    records = []
                    for _ in range(100):
                        page = operation(
                            io.BytesIO(raw), *arguments, cursor=cursor,
                            limit=1, output_bytes=4096, **extra,
                        )
                        pages.append(page)
                        records.extend(page[record_key])
                        cursor = page.get("next_cursor")
                        if cursor is None:
                            break
                    else:
                        self.fail("L5 cursor pagination did not terminate")
                    self.assertGreater(len(pages), 1)
                    self.assertTrue(pages[-1]["complete"])
                    self.assertFalse(pages[-1]["has_more"])
                    identities = [json.dumps(record, sort_keys=True) for record in records]
                    self.assertEqual(len(identities), len(set(identities)))
                    reference = operation(
                        io.BytesIO(raw), *arguments, limit=1000,
                        output_bytes=None, **extra,
                    )[record_key]
                    self.assertEqual(records, reference)
                    collected.append(records)
                self.assertEqual(collected[0], collected[1])

    def test_l3_l4_bytes_are_unchanged(self):
        sources = dict(SOURCES)
        sources["docs/readme.txt"] = b"Run the helper example.\nSecond line.\n"
        expected = {
            "L3": (2135, "3138c50834441cdbd4f8f3e14aa60b1f577f491821333eaaeed40fea8b02aa63"),
            "L4": (8736, "16d7ab22c0c93890f9c11e2d8c0d9f7886930e07be68b5c0a7d58ba49e117af4"),
        }
        for level, (size, digest) in expected.items():
            with self.subTest(level=level):
                raw = self._export(f"unchanged-{level}.cold", sources, level)
                self.assertEqual(len(raw), size)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)

    def test_binary_crlf_empty_deduplicated_and_long_token_sources(self):
        long_token = b"ab" * 600
        sources = {
            "a.py": b"def alpha():\r\n    return 1\r\n",
            "copy.py": b"def alpha():\r\n    return 1\r\n",
            "empty.txt": b"",
            "late-binary.dat": b"A" * 100 + b"\x00\x01\x02" + b"B" * 40,
            "long.py": b"value = " + long_token + b"\n",
        }
        with mock.patch.object(context_v2, "FRAME_BYTES", 64), \
                mock.patch.object(v2, "CHUNK_BYTES", 128), \
                mock.patch.object(v2, "PAGE_FANOUT", 4):
            raw = self._export("rich.cold", sources)
            reader = v2.Reader(io.BytesIO(raw))
            verified = reader.verify()
            self.assertEqual(verified["integrity"], "VERIFIED")
            self.assertEqual(legacy.decode_cold(io.BytesIO(raw)), sources)
            context = context_v2.ContextReader(reader)
            binary = context.coverage("late-binary.dat")
            self.assertEqual(binary["index_status"], "not_indexed")
            self.assertEqual(binary["line_count"], 0)
            self.assertGreater(binary["posting_count"], 0)
            self.assertIn("binary_control_characters", binary["warnings"])
            first_line = context.line("a.py", 1)
            self.assertEqual(first_line["terminator_bytes"], 2)
            terms = [key for key, _ in reader._iter_tree(
                context.descriptor["terms_index"], context.terms_kind,
            )]
            self.assertTrue(any(key.startswith("H:") for key in terms))
            self.assertEqual(context.coverage("empty.txt")["line_count"], 0)


if __name__ == "__main__":
    unittest.main()
