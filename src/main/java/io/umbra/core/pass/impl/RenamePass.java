package io.umbra.core.pass.impl;

import io.umbra.core.api.Pass;
import io.umbra.core.api.PassContext;
import io.umbra.core.config.UmbraConfig;
import io.umbra.core.config.UmbraConfig.RenamerOptions;
import io.umbra.core.engine.MappingSet;
import io.umbra.core.enterprise.MappingReader;
import io.umbra.core.model.ClassInfo;
import io.umbra.core.model.ClassPool;
import io.umbra.core.model.Hierarchy;
import io.umbra.core.model.ClassInfo.Source;
import io.umbra.core.model.ClassPool.Resource;
import io.umbra.core.modern.ModernBytecodeSupport;
import io.umbra.core.modern.ModernBytecodeSupport.Report;
import io.umbra.core.rules.Glob;
import io.umbra.core.rules.RuleSet;
import io.umbra.core.util.DecoyNames;
import io.umbra.core.util.Jars;
import io.umbra.core.util.MappingWriter;
import io.umbra.core.util.NameGenerator;
import io.umbra.core.util.UnicodeAlphabets;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.Map.Entry;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

public final class RenamePass implements Pass {
   private static final String CHINESE_ALPHABET = UnicodeAlphabets.CHINESE;
   private static final Set<String> REFLECTIVE_OWNERS = new HashSet<>(
      Arrays.asList("java/lang/invoke/MethodHandles$Lookup", "java/lang/Class", "java/lang/invoke/MethodType")
   );
   private static final Set<String> REFLECTIVE_METHODS = new HashSet<>(
      Arrays.asList(
         "findStatic",
         "findVirtual",
         "findSpecial",
         "findConstructor",
         "findGetter",
         "findSetter",
         "findStaticGetter",
         "findStaticSetter",
         "findVarHandle",
         "findStaticVarHandle",
         "unreflect",
         "unreflectSpecial",
         "unreflectConstructor",
         "getMethod",
         "getDeclaredMethod",
         "getField",
         "getDeclaredField"
      )
   );

   public String name() {
      return "rename";
   }

   public int order() {
      return 50;
   }

   public boolean enabled(PassContext var1) {
      return var1.config().renamer().enabled();
   }

   public void run(PassContext var1) throws IOException {
      UmbraConfig var2 = var1.config();
      ClassPool var3 = var1.classes();
      Hierarchy var4 = var1.hierarchy();
      RuleSet var5 = var1.rules();
      MappingSet var6 = var1.mappings();
      RenamerOptions var7 = var2.renamer();
      boolean var8 = "true".equalsIgnoreCase(String.valueOf(var2.option("renamer.chinese", "false")).trim());
      String var9 = var8 ? CHINESE_ALPHABET : var7.dictionary();
      LinkedHashMap<String, ClassNode> var10 = new LinkedHashMap<String, ClassNode>(var3.classes());
      ArrayList<String> var11 = new ArrayList<String>(var10.keySet());
      Collections.sort(var11);
      boolean var12 = "true".equalsIgnoreCase(String.valueOf(var2.option("renamer.records", "false")).trim());
      HashSet<String> var13 = new HashSet<String>();

      for (String var15 : var11) {
         ClassNode var16 = (ClassNode)var10.get(var15);
         if (!var3.isFrozen(var15) && var5.allowClassRename(var16) && (var16.access & 8192) == 0 && (var12 || (var16.access & 65536) == 0)) {
            var13.add(var15);
         }
      }

      Set<String> var37 = agentEntryClasses(var3, var10);
      if (!var37.isEmpty()) {
         for (String var40 : var37) {
            var13.remove(var40);
         }

         var1.stats().add("rename.agentEntryPinned", (long)var37.size());
         var1.log().info("rename: keeping %d java-agent entry class name(s) stable: %s", new Object[]{var37.size(), var37});
      }

      MappingSet var39 = null;
      if (!var2.mapping().inputFile().trim().isEmpty()) {
         Path var41 = resolveInputMapping(var2);
         if (Files.exists(var41)) {
            var39 = MappingReader.read(var41);
            var1.log().info("rename: loaded previous mapping %s", new Object[]{var41});
         } else {
            var1.log().warn("rename: previous mapping not found: %s", new Object[]{var41});
         }
      }

      LinkedHashMap var42 = new LinkedHashMap();
      LinkedHashMap var17 = new LinkedHashMap();
      HashSet var18 = new HashSet(var11);
      if (var39 != null && var7.renameClasses()) {
         for (Entry var20 : var39.classes().entrySet()) {
            String var21 = (String)var20.getKey();
            String var22 = (String)var20.getValue();
            if (var10.containsKey(var21) && var13.contains(var21) && !var21.equals(var22)) {
               if (var18.contains(var22)) {
                  var1.log().warn("rename: previous class mapping %s -> %s collides; regenerating", new Object[]{var21, var22});
               } else {
                  var42.put(var21, var22);
                  var6.mapClass(var21, var22);
                  if (!packageOf(var21).equals(packageOf(var22))) {
                     var17.put(packageOf(var21), packageOf(var22));
                  }

                  var18.add(var22);
               }
            }
         }
      }

      LinkedHashMap<String, String> var43 = new LinkedHashMap<String, String>();
      LinkedHashMap var44 = new LinkedHashMap();
      Map var45 = this.renameClasses(var1, var10, var11, var13, var42, var18, var17, var43, var44);
      HashSet var46 = new HashSet();
      Set var23 = reflectiveNamePins(var10.values());
      if (!var23.isEmpty()) {
         var1.stats().add("rename.reflectivePins", (long)var23.size());
         var1.log().info("rename: keeping %d member name(s) stable for reflective lookups: %s", new Object[]{var23.size(), var23});
      }

      HashSet var24 = new HashSet();
      Set var25 = baitNames(var1);
      if (var7.renameMethods() || var7.renameFields()) {
         this.pinMembers(var4, var5, var10, var11, var13, var46, var24, var25);
      }

      if (var39 != null) {
         this.seedMemberMappings(var1, var39, var13, var46, var24);
      }

      NameGenerator var26 = new NameGenerator(var1.random(), "", var9, var7.minimumNameLength());
      HashSet<String> var27 = new HashSet<String>();

      for (ClassNode var29 : var10.values()) {
         for (MethodNode var31 : var29.methods) {
            var27.add(var31.name);
         }

         for (FieldNode var52 : var29.fields) {
            var27.add(var52.name);
         }
      }

      int var47 = 0;
      int var48 = 0;

      for (String var53 : var11) {
         if (var13.contains(var53)) {
            ClassNode var32 = (ClassNode)var10.get(var53);
            if (var7.renameMethods()) {
               for (MethodNode var34 : var32.methods) {
                  if (!var34.name.startsWith("<") && !ModernBytecodeSupport.isLambdaSerializationHook(var34.name)) {
                     String var35 = var34.name + var34.desc;
                     if (!var46.contains(var35) && !var23.contains(var34.name) && ((var34.access & 256) == 0 || !var3.isGenerated(var53))) {
                        String var36 = var6.mappedMethod(var34.name, var34.desc);
                        if (var36.equals(var34.name)) {
                           var36 = uniqueMember(var26, var34.name, var27);
                           var27.add(var36);
                           var6.mapMethod(var53, var34.name, var34.desc, var36);
                           var47++;
                        } else {
                           var6.mapMethod(var53, var34.name, var34.desc, var36);
                        }
                     }
                  }
               }
            }

            if (var7.renameFields()) {
               for (FieldNode var63 : var32.fields) {
                  String var70 = var63.name + ":" + var63.desc;
                  if (!var24.contains(var70) && !var23.contains(var63.name)) {
                     String var77 = var6.mappedField(var63.name, var63.desc);
                     if (var77.equals(var63.name)) {
                        var77 = uniqueMember(var26, var63.name, var27);
                        var27.add(var77);
                        var6.mapField(var53, var63.name, var63.desc, var77);
                        var48++;
                     } else {
                        var6.mapField(var53, var63.name, var63.desc, var77);
                     }
                  }
               }
            }
         }
      }

      Report var51 = new Report();

      for (String var57 : var11) {
         ModernBytecodeSupport.linkRecordComponents((ClassNode)var10.get(var57), var6, var51);
         ModernBytecodeSupport.countRemappedAttributes((ClassNode)var10.get(var57), var6, var51);
      }

      for (String var58 : var11) {
         ModernBytecodeSupport.rewriteInvokeDynamic((ClassNode)var10.get(var58), var3, var6, var13, var51);
         ModernBytecodeSupport.rewriteDeserializeLambda((ClassNode)var10.get(var58), var6, var51);
      }

      UmbraRemapper var56 = new UmbraRemapper(
         var4, var6, var13, var17, var1.config().reflection().rewriteClassStrings(), reflectionStrings(var1.classes().getMeta("reflection.classStrings"))
      );
      LinkedHashMap var59 = new LinkedHashMap();

      for (String var64 : var11) {
         ClassNode var71 = (ClassNode)var10.get(var64);
         if (var3.isFrozen(var64)) {
            var59.put(var64, var71);
         } else {
            ClassNode var79 = new ClassNode();
            var71.accept(new ClassRemapper(var79, var56));
            var59.put(var64, var79);
         }
      }

      var3.applyRenames(var45, var59);
      HashSet var62 = new HashSet();

      for (String var72 : var11) {
         String var80 = var45.containsKey(var72) ? (String)var45.get(var72) : var72;
         if (!var3.classes().containsKey(var80)) {
            var62.add(var80);
         }
      }

      for (ClassNode var73 : var3.classes().values()) {
         ModernBytecodeSupport.rewriteAttributes(var73, var62, var51);
      }

      for (String var74 : var43.values()) {
         var3.freeze(var74);
      }

      for (ClassNode var75 : var3.classes().values()) {
         var4.addInput(var75);
      }

      if (var2.mapping().enabled()) {
         Path var69 = mappingPath(var2);
         MappingWriter.write(var69, var6);
         var1.log().info("rename: mapping written to %s", new Object[]{var69.toAbsolutePath()});
      }

      var1.stats().add("classes.renamed", (long)var45.size());
      var1.stats().add("methods.renamed", (long)var47);
      var1.stats().add("fields.renamed", (long)var48);
      var1.stats().add("modern.records", (long)var51.records);
      var1.stats().add("modern.sealed", (long)var51.sealed);
      var1.stats().add("modern.nest", (long)var51.nest);
      var1.stats().add("modern.indy", (long)var51.indy);
      var1.stats().add("modern.skipped", (long)var51.skipped);
      var1.stats().add("rename.strategy." + strategyName(var1), 1L);
      var1.stats().add("rename.decoy.packages", (long)var44.size());
      var1.stats().add("rename.bait.methods", (long)var25.size());
      var1.log()
         .info(
            "rename: %d classes, %d methods, %d fields renamed (strategy=%s, %d decoy packages, %d bait names)",
            new Object[]{var45.size(), var47, var48, strategyName(var1), var44.size(), var25.size()}
         );
   }

   private Map<String, String> renameClasses(
      PassContext var1,
      Map<String, ClassNode> var2,
      List<String> var3,
      Set<String> var4,
      Map<String, String> var5,
      Set<String> var6,
      Map<String, String> var7,
      Map<String, String> var8,
      Map<String, String> var9
   ) {
      boolean var10 = "true".equalsIgnoreCase(String.valueOf(var1.config().option("renamer.chinese", "false")).trim());
      RenamerOptions var11 = var1.config().renamer();
      LinkedHashMap var12 = new LinkedHashMap();
      if (!var11.renameClasses()) {
         return var12;
      } else {
         var12.putAll(var5);
         String var13 = var10 ? CHINESE_ALPHABET : var11.dictionary();
         NameGenerator var14 = new NameGenerator(var1.random(), var11.prefix(), "keywords".equalsIgnoreCase(var13) ? "" : var13, var11.minimumNameLength());
         boolean var15 = var11.repackage() && "*".equals(var11.repackagePackage().trim());
         NameGenerator var16 = var10
            ? new NameGenerator(
               var1.random(),
               "",
               "的一是在不了有和人这中大为上个国我以要他时来用们生到作地于出就分对成会可主发年动同工也能下过子说产种面而方后多定行学法所民得经十三之进着等部度家电力里如水化高自二理起小物现实加量都两体制机当使点从业本去把性好应开它合还因由其些然前外天政四日那社义事平形相全表间样与关各重新线内数正心反你明看原又么利比或但质气第向道命此变条只没结解问意建月公无系军很情者最立代想已通并提直题党程展五果料象员革位入常文总次品式活设及管特件长求老头基资边流路级少图山统接知较将组见计别她手角期根论运农指几九区强放决西被干做必战先回则任取据处队南给色光门即保治北造百规热领七海口东导器压志世金增争济阶油思术极交受联什认六共权收证改清己美再采转更单风切打白教速花带安场身车例真务具万每目至达走积示议声报斗完类八离华名确才科张信马节话米整空元况今集温传土许步群广石记需段研界拉林律叫且究观越织装影算低持音众书布复容儿须际商非验连断深难近矿千周委素技备半办青省列习响约支般史感劳便团往酸历市克何除消构府称太准精值号率族维划选标写存候毛亲快效斯院查江型眼王按格养易置派层片始却专状育厂京识适属圆包火住调满县局照参红细引听该铁价严龙飞",
               1
            )
            : new NameGenerator(var1.random(), "", "", 1);
         HashSet var17 = new HashSet();

         for (String var19 : var3) {
            String var20 = packageOf(var19);
            if (!var20.isEmpty()) {
               var17.add(var20);
            }
         }

         LinkedHashMap var35 = new LinkedHashMap();
         ArrayList<String> var36 = new ArrayList<String>(var3);
         Collections.sort(var36, new java.util.Comparator<String>() {
            public int compare(String a, String b) {
               int da = depth(a);
               int db = depth(b);
               return da != db ? da - db : a.compareTo(b);
            }
         });
         ArrayList<String> var37 = new ArrayList<String>(var36.size());
         ArrayList<String> var21 = new ArrayList<String>();
         int var22 = -1;

         for (String var24 : var36) {
            int var25 = depth(var24);
            if (var25 != var22) {
               if (!var21.isEmpty()) {
                  Collections.shuffle(var21, var1.random());
                  var37.addAll(var21);
                  var21 = new ArrayList();
               }

               var22 = var25;
            }

            var21.add(var24);
         }

         if (!var21.isEmpty()) {
            Collections.shuffle(var21, var1.random());
            var37.addAll(var21);
         }

         if (var15 && !var11.repackageKept().isEmpty()) {
            ArrayList<Glob> var38 = new ArrayList<Glob>();

            for (String var43 : var11.repackageKept()) {
               if (var43 != null && !var43.trim().isEmpty()) {
                  var38.add(new Glob(var43.trim()));
               }
            }

            for (String var44 : var3) {
               if (!var12.containsKey(var44) && !var1.classes().isFrozen(var44)) {
                  boolean var26 = false;

                  for (Glob var28 : var38) {
                     if (var28.matches(var44)) {
                        var26 = true;
                        break;
                     }
                  }

                  if (var26) {
                     String var48 = packageOf(var44);
                     if (!var48.isEmpty()) {
                        String var51 = mapPackage(var48, var35, var17, var16);
                        String var29 = var44.substring(var44.lastIndexOf(47) + 1);
                        String var30 = var51 + "/" + var29;
                        if (var6.contains(var30)) {
                           var1.log().warn("rename: package-only mapping collision for %s -> %s", new Object[]{var44, var30});
                        } else {
                           var12.put(var44, var30);
                           var1.mappings().mapClass(var44, var30);
                           var7.put(var48, var51);
                           var6.add(var30);
                           var8.put(var44, var30);
                        }
                     }
                  }
               }
            }
         }

         String var39 = strategyName(var1);
         boolean var42 = !var10 && ("disguise".equals(var39) || "mixed".equals(var39));
         boolean var45 = !var10 && "mixed".equals(var39);
         if (var42) {
            String var46 = DecoyNames.buildSegment(var1.config().seed());
            LinkedHashMap<String, List<String>> var49 = new LinkedHashMap<String, List<String>>();

            for (String var55 : var3) {
               if (var4.contains(var55) && !var12.containsKey(var55)) {
                  int var58 = var55.lastIndexOf(47);
                  int var31 = var55.lastIndexOf(36);
                  if (var31 <= var58) {
                     String var32 = packageOf(var55);
                     if (!var32.isEmpty()) {
                        List<String> var33 = var49.get(var32);
                        if (var33 == null) {
                           var33 = new ArrayList<String>();
                           var49.put(var32, var33);
                        }

                        var33.add(var55);
                     }
                  }
               }
            }

            for (String var56 : var49.keySet()) {
               if (!var45 || var1.random().nextInt(100) < 50) {
                  for (int var59 = 0; var59 < 8; var59++) {
                     String var61 = DecoyNames.packageName(var1.random(), var46);
                     if (!DecoyNames.reservedPackage(var61) && !var17.contains(var61) && !var9.containsValue(var61)) {
                        var9.put(var56, var61);
                        break;
                     }
                  }
               }
            }
         }

         Iterator var47 = var37.iterator();

         while (true) {
            String var50;
            String var57;
            int var60;
            int var62;
            label185:
            while (true) {
               if (!var47.hasNext()) {
                  return var12;
               }

               var50 = (String)var47.next();
               ClassNode var54 = (ClassNode)var2.get(var50);
               if (var4.contains(var50) && !var12.containsKey(var50)) {
                  var60 = var50.lastIndexOf(47);
                  var62 = var50.lastIndexOf(36);
                  if (var62 > var60) {
                     String var64 = var50.substring(0, var62);
                     String var66 = (String)var12.get(var64);
                     if (var66 == null) {
                        continue;
                     }

                     String var34 = var50.substring(var62 + 1);
                     if (var34.matches("\\d+")) {
                        var57 = var66 + "$" + var34;

                        while (true) {
                           if (!var6.contains(var57)) {
                              break label185;
                           }

                           var57 = var66 + "$" + var14.next();
                        }
                     }

                     var57 = var66 + "$" + var14.next();

                     while (true) {
                        if (!var6.contains(var57)) {
                           break label185;
                        }

                        var57 = var66 + "$" + var14.next();
                     }
                  }

                  String var63 = packageOf(var50);
                  String var65 = (String)var9.get(var63);
                  if (var65 != null) {
                     var57 = uniqueDecoy(var1.hierarchy(), var6, var14, var65, var1.random());
                     break;
                  }

                  if (var15 && !var63.isEmpty()) {
                     var63 = mapPackage(var63, var35, var17, var16);
                  } else if (var11.repackage()) {
                     var63 = NameGenerator.normalizePackage(var11.repackagePackage());
                  }

                  var57 = uniqueClass(var1.hierarchy(), var6, var14, var63);
                  break;
               }
            }

            if (!var57.equals(var50)) {
               var12.put(var50, var57);
               var1.mappings().mapClass(var50, var57);
               if (var62 <= var60 && !packageOf(var50).equals(packageOf(var57))) {
                  var7.put(packageOf(var50), packageOf(var57));
               }

               var6.add(var57);
            }
         }
      }
   }

   private static Set<String> reflectionStrings(String var0) {
      return (Set<String>)(var0 != null && !var0.isEmpty() ? new HashSet<>(Arrays.asList(var0.split(";"))) : Collections.emptySet());
   }

   private static Set<String> reflectiveNamePins(Collection<ClassNode> var0) {
      HashSet var1 = new HashSet();

      for (ClassNode var3 : var0) {
         for (MethodNode var5 : var3.methods) {
            if (var5.instructions != null && var5.instructions.size() != 0) {
               AbstractInsnNode[] var6 = var5.instructions.toArray();

               for (int var7 = 0; var7 < var6.length; var7++) {
                  if (var6[var7] instanceof MethodInsnNode) {
                     MethodInsnNode var8 = (MethodInsnNode)var6[var7];
                     if (REFLECTIVE_OWNERS.contains(var8.owner) && REFLECTIVE_METHODS.contains(var8.name)) {
                        for (int var9 = var7 - 1; var9 >= 0 && var9 >= var7 - 6; var9--) {
                           if (var6[var9] instanceof LdcInsnNode) {
                              Object var10 = ((LdcInsnNode)var6[var9]).cst;
                              if (var10 instanceof String) {
                                 String var11 = (String)var10;
                                 if (!var11.isEmpty() && var11.indexOf(47) < 0 && var11.indexOf(46) < 0) {
                                    var1.add(var11);
                                 }
                              }
                           }
                        }
                     }
                  }
               }
            }
         }
      }

      return var1;
   }

   private void pinMembers(
      Hierarchy var1, RuleSet var2, Map<String, ClassNode> var3, List<String> var4, Set<String> var5, Set<String> var6, Set<String> var7, Set<String> var8
   ) {
      for (String var10 : var4) {
         ClassNode var11 = (ClassNode)var3.get(var10);
         boolean var12 = var5.contains(var10);

         for (MethodNode var14 : var11.methods) {
            String var15 = var14.name + var14.desc;
            boolean var16 = !var12
               || (var11.access & 512) != 0
               || var2.keepMethod(var10, var14)
               || isEnumSynthetic(var11, var14)
               || var8.contains(var14.name)
               || overridesLibrary(var1, var11, var14);
            if (var16) {
               var6.add(var15);
            }
         }

         for (FieldNode var18 : var11.fields) {
            String var19 = var18.name + ":" + var18.desc;
            boolean var20 = !var12 || var2.keepField(var10, var18) || isEnumSyntheticField(var11, var18) || inheritsLibraryField(var1, var11, var18);
            if (var20) {
               var7.add(var19);
            }
         }
      }
   }

   private void seedMemberMappings(PassContext var1, MappingSet var2, Set<String> var3, Set<String> var4, Set<String> var5) {
      RenamerOptions var6 = var1.config().renamer();
      if (var6.renameMethods()) {
         for (Entry var8 : var2.methods().entrySet()) {
            String[] var9 = ((String)var8.getKey()).split("#", 3);
            if (var9.length == 3) {
               String var10 = var9[0];
               String var11 = var9[1];
               String var12 = var9[2];
               if (var3.contains(var10) && !var4.contains(var11 + var12)) {
                  String var13 = var1.mappings().mappedMethod(var11, var12);
                  if (var13.equals(var11)) {
                     var1.mappings().mapMethod(var10, var11, var12, (String)var8.getValue());
                  } else if (!var13.equals(var8.getValue())) {
                     var1.log().warn("rename: method mapping conflict for %s%s: %s vs %s", new Object[]{var11, var12, var13, var8.getValue()});
                  } else {
                     var1.mappings().mapMethod(var10, var11, var12, (String)var8.getValue());
                  }
               }
            }
         }
      }

      if (var6.renameFields()) {
         for (Entry var15 : var2.fields().entrySet()) {
            String[] var16 = ((String)var15.getKey()).split("#", 3);
            if (var16.length == 3) {
               String var17 = var16[0];
               String var18 = var16[1];
               String var19 = var16[2];
               if (var3.contains(var17) && !var5.contains(var18 + ":" + var19)) {
                  String var20 = var1.mappings().mappedField(var18, var19);
                  if (var20.equals(var18)) {
                     var1.mappings().mapField(var17, var18, var19, (String)var15.getValue());
                  } else if (!var20.equals(var15.getValue())) {
                     var1.log().warn("rename: field mapping conflict for %s:%s: %s vs %s", new Object[]{var18, var19, var20, var15.getValue()});
                  } else {
                     var1.mappings().mapField(var17, var18, var19, (String)var15.getValue());
                  }
               }
            }
         }
      }
   }

   private static String mapPackage(String var0, Map<String, String> var1, Set<String> var2, NameGenerator var3) {
      String var4 = (String)var1.get(var0);
      if (var4 == null) {
         do {
            var4 = var3.next();
         } while (var4.isEmpty() || var2.contains(var4));

         var2.add(var4);
         var1.put(var0, var4);
      }

      return var4;
   }

   private static Path resolveInputMapping(UmbraConfig var0) {
      Path var1 = Paths.get(var0.mapping().inputFile().trim());
      if (var1.isAbsolute()) {
         return var1;
      } else {
         Path var2 = var0.output().toAbsolutePath().getParent();
         return var2 == null ? var1 : var2.resolve(var1);
      }
   }

   private static boolean isEnumSynthetic(ClassNode var0, MethodNode var1) {
      return (var0.access & 16384) == 0
         ? false
         : "values".equals(var1.name) && ("()[L" + var0.name + ";").equals(var1.desc)
            || "valueOf".equals(var1.name) && ("(Ljava/lang/String;)L" + var0.name + ";").equals(var1.desc)
            || "$values".equals(var1.name);
   }

   private static boolean isEnumSyntheticField(ClassNode var0, FieldNode var1) {
      return (var0.access & 16384) != 0 && ("$VALUES".equals(var1.name) || (var1.access & 16384) != 0);
   }

   private static boolean overridesLibrary(Hierarchy var0, ClassNode var1, MethodNode var2) {
      if ((var2.access & 10) != 0) {
         return false;
      } else if (!declaredInKnownHierarchy(var0, var1)) {
         return true;
      } else {
         ClassInfo var3 = var0.resolveMethod(var1.superName, var2.name, var2.desc);
         if (var3 != null && !var3.isInput()) {
            return true;
         } else {
            for (String var5 : var1.interfaces) {
               ClassInfo var6 = var0.resolveMethod(var5, var2.name, var2.desc);
               if (var6 != null && !var6.isInput()) {
                  return true;
               }
            }

            return false;
         }
      }
   }

   private static boolean inheritsLibraryField(Hierarchy var0, ClassNode var1, FieldNode var2) {
      ClassInfo var3 = var0.resolveField(var1.superName, var2.name, var2.desc);
      if (var3 != null && !var3.isInput()) {
         return true;
      } else {
         for (String var5 : var1.interfaces) {
            ClassInfo var6 = var0.resolveField(var5, var2.name, var2.desc);
            if (var6 != null && !var6.isInput()) {
               return true;
            }
         }

         return false;
      }
   }

   private static boolean declaredInKnownHierarchy(Hierarchy var0, ClassNode var1) {
      if (var1.superName != null && var0.resolve(var1.superName).source() == Source.UNKNOWN) {
         return false;
      } else {
         for (String var3 : var1.interfaces) {
            if (var0.resolve(var3).source() == Source.UNKNOWN) {
               return false;
            }
         }

         return true;
      }
   }

   private static String strategyName(PassContext var0) {
      String var1 = var0.config().option("renamer.strategy", "mixed");
      if (var1 == null) {
         return "mixed";
      } else {
         String var2 = var1.trim().toLowerCase(Locale.ROOT);
         return !"disguise".equals(var2) && !"flat".equals(var2) ? "mixed" : var2;
      }
   }

   private static Set<String> baitNames(PassContext var0) {
      HashSet var1 = new HashSet();
      if ("flat".equals(strategyName(var0))) {
         return var1;
      } else {
         String var2 = var0.config().option("renamer.baitNames", "main,run,start");
         if (var2 == null) {
            return var1;
         } else {
            for (String var6 : var2.split(",")) {
               String var7 = var6.trim();
               if (!var7.isEmpty()) {
                  var1.add(var7);
               }
            }

            return var1;
         }
      }
   }

   private static String uniqueDecoy(Hierarchy var0, Set<String> var1, NameGenerator var2, String var3, Random var4) {
      for (int var5 = 0; var5 < 64; var5++) {
         String var6 = var3 + "/" + DecoyNames.simpleName(var4);
         if (!var1.contains(var6) && !var0.isKnown(var6) && !DecoyNames.existsInJdk(var6)) {
            var1.add(var6);
            return var6;
         }
      }

      return uniqueClass(var0, var1, var2, var3);
   }

   private static String uniqueClass(Hierarchy var0, Set<String> var1, NameGenerator var2, String var3) {
      for (int var4 = 0; var4 < 10000; var4++) {
         String var5 = var2.next();
         String var6 = var3.isEmpty() ? var5 : var3 + "/" + var5;
         if (!var1.contains(var6) && !var0.isKnown(var6)) {
            var1.add(var6);
            return var6;
         }
      }

      throw new IllegalStateException("Unable to allocate a unique class name in package " + var3);
   }

   private static String uniqueMember(NameGenerator var0, String var1, Collection<String> var2) {
      for (int var3 = 0; var3 < 10000; var3++) {
         String var4 = var0.next();
         if (!var4.equals(var1) && !var2.contains(var4)) {
            return var4;
         }
      }

      throw new IllegalStateException("Unable to allocate a unique member name");
   }

   private static String packageOf(String var0) {
      int var1 = var0.lastIndexOf(47);
      return var1 < 0 ? "" : var0.substring(0, var1);
   }

   private static int depth(String var0) {
      int var1 = 0;
      int var2 = var0.lastIndexOf(47);

      for (int var3 = var2 + 1; var3 < var0.length(); var3++) {
         if (var0.charAt(var3) == '$') {
            var1++;
         }
      }

      return var1;
   }

   private static Path mappingPath(UmbraConfig var0) {
      Path var1 = Paths.get(var0.renamer().mappingFile());
      if (var1.isAbsolute()) {
         return var1;
      } else {
         Path var2 = var0.output().toAbsolutePath().getParent();
         return var2 == null ? var1 : var2.resolve(var1);
      }
   }

   private static Set<String> agentEntryClasses(ClassPool var0, Map<String, ClassNode> var1) {
      HashSet var2 = new HashSet();
      Resource var3 = var0.resource("META-INF/MANIFEST.MF");
      if (var3 == null) {
         return var2;
      } else {
         Map var4 = Jars.parseManifest(var3.bytes());

         for (String var8 : new String[]{"Premain-Class", "Agent-Class", "Launcher-Agent-Class"}) {
            String var9 = (String)var4.get(var8);
            if (var9 != null && !var9.trim().isEmpty()) {
               String var10 = var9.trim().replace('.', '/');
               if (var1.containsKey(var10)) {
                  var2.add(var10);
               }
            }
         }

         return var2;
      }
   }

   private static final class UmbraRemapper extends Remapper {
   private final Hierarchy hierarchy;
   private final MappingSet mappings;
   private final Set<String> memberRenamable;
   private final Map<String, String> packageMap;
   private final boolean rewriteClassStrings;
   private final Set<String> rewriteStrings;

   UmbraRemapper(Hierarchy var1, MappingSet var2, Set<String> var3, Map<String, String> var4, boolean var5, Set<String> var6) {
      this.hierarchy = var1;
      this.mappings = var2;
      this.memberRenamable = var3;
      this.packageMap = var4;
      this.rewriteClassStrings = var5;
      this.rewriteStrings = var6;
   }

   public String mapPackageName(String var1) {
      String var2 = this.packageMap.get(var1);
      return var2 == null ? var1 : var2;
   }

   public String map(String var1) {
      return this.mappings.mappedClass(var1);
   }

   public Object mapValue(Object var1) {
      if (this.rewriteClassStrings && var1 instanceof String) {
         String var2 = (String)var1;
         String var3 = this.rewriteDescriptorText(var2);
         if (var3 != null && mentionsKnownClass(var2, this.rewriteStrings)) {
            return var3;
         }

         if (this.rewriteStrings.contains(var2)) {
            String var4 = var2.replace('.', '/');
            String var5 = this.mappings.mappedClass(var4);
            if (!var5.equals(var4)) {
               return var2.indexOf(47) < 0 ? var5.replace('/', '.') : var5;
            }
         }
      }

      return super.mapValue(var1);
   }

   private static boolean mentionsKnownClass(String var0, Set<String> var1) {
      for (String var3 : var1) {
         if (var3.indexOf(47) >= 0 && var0.indexOf(var3) >= 0) {
            return true;
         }
      }

      return false;
   }

   private String rewriteDescriptorText(String var1) {
      if (var1.length() < 3) {
         return null;
      } else {
         boolean var2 = var1.charAt(0) == '(';
         boolean var3 = var1.charAt(0) == 'L' && var1.charAt(var1.length() - 1) == ';';
         if (!var2 && !var3) {
            return null;
         } else {
            StringBuilder var4 = new StringBuilder(var1.length() + 16);
            boolean var5 = false;
            int var6 = 0;

            while (var6 < var1.length()) {
               char var7 = var1.charAt(var6);
               if (var7 == 'L') {
                  int var8 = var1.indexOf(59, var6);
                  if (var8 > var6 + 1) {
                     String var9 = var1.substring(var6 + 1, var8);
                     if (isInternalName(var9)) {
                        String var10 = this.mappings.mappedClass(var9);
                        if (!var10.equals(var9)) {
                           var4.append('L').append(var10).append(';');
                           var5 = true;
                           var6 = var8 + 1;
                           continue;
                        }
                     }
                  }
               }

               var4.append(var7);
               var6++;
            }

            return var5 ? var4.toString() : null;
         }
      }
   }

   private static boolean isInternalName(String var0) {
      if (var0.isEmpty()) {
         return false;
      } else {
         for (int var1 = 0; var1 < var0.length(); var1++) {
            char var2 = var0.charAt(var1);
            if (var2 == '.' || var2 == ';' || var2 == '[' || var2 == '(' || var2 == ')' || var2 == ' ') {
               return false;
            }
         }

         return true;
      }
   }

   public String mapMethodName(String var1, String var2, String var3) {
      if (var2.startsWith("<")) {
         return var2;
      } else {
         ClassInfo var4 = this.hierarchy.resolveMethod(var1, var2, var3);
         return var4 != null && this.memberRenamable.contains(var4.name()) ? this.mappings.mappedMethod(var2, var3) : var2;
      }
   }

   public String mapFieldName(String var1, String var2, String var3) {
      ClassInfo var4 = this.hierarchy.resolveField(var1, var2, var3);
      return var4 != null && this.memberRenamable.contains(var4.name()) ? this.mappings.mappedField(var2, var3) : var2;
   }

   public String mapInvokeDynamicMethodName(String var1, String var2) {
      return var1;
   }

   public String mapRecordComponentName(String var1, String var2, String var3) {
      return this.mapFieldName(var1, var2, var3);
   }
}

}
